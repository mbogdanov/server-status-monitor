import http.client
import io
import json
import os
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ingestor  # noqa: E402


BANNED_IPS = [f"198.51.100.{i}" for i in range(1, 21)]
TARGET_IP = "203.0.113.50"
TOP_IPS = BANNED_IPS[:10] + [f"203.0.113.{i}" for i in range(1, 6)]


@pytest.fixture(autouse=True)
def reset_geoip_state(tmp_path, monkeypatch):
    """Isolate in-memory caches, thread-local connections, and CACHE_FILE per test."""
    with ingestor.geoip_lock:
        ingestor.geoip_cache.clear()
        ingestor._geoip_negative_cache.clear()
        ingestor._geoip_inflight.clear()
        ingestor._geoip_cache_dirty = False
        ingestor._geoip_last_save_ts = 0.0
    ingestor._close_thread_geoip_conn()
    monkeypatch.setattr(ingestor, "CACHE_FILE", str(tmp_path / "geoip_cache.json"))
    yield
    ingestor._close_thread_geoip_conn()


def _make_ipwhois_payload(ip: str) -> dict:
    return {
        "success": True,
        "country": f"Country-{ip.split('.')[-1]}",
        "country_code": "US",
        "region": "California",
        "city": "Mountain View",
        "connection": {
            "isp": "Example Cloud",
            "org": "Example Org",
            "asn": 64500,
            "domain": "example.net",
        },
        "security": {
            "hosting": True,
            "proxy": False,
            "vpn": False,
            "tor": False,
        },
    }


def _make_f2b_proc(ips):
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = (
        "Status for the jail: sshd\n"
        "|- Filter\n"
        "`- Actions\n"
        "   `- Banned IP list:\t" + " ".join(ips) + "\n"
    )
    return proc


def _make_es_response(top_ips=None):
    top_ips = top_ips or []
    payload = {
        "hits": {"total": {"value": 42}, "hits": []},
        "aggregations": {
            "attacks_24h": {"doc_count": 12},
            "top_ips": {"buckets": [{"key": ip, "doc_count": 5} for ip in top_ips]},
            "top_targets": {"buckets": [{"key": "SSH: user 'root'", "doc_count": 12}]},
            "top_countries": {"buckets": [{"key": "Country-1", "doc_count": 12}]},
            "targets": {"buckets": [{"key": "SSH: user 'root'", "doc_count": 7}]},
            "attack_types": {"buckets": [{"key": "ssh_bruteforce", "doc_count": 7}]},
            "first_seen": {"value_as_string": "2026-01-01T00:00:00.000Z"},
            "last_seen": {"value_as_string": "2026-01-02T00:00:00.000Z"},
        },
    }
    resp = MagicMock()
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


def test_get_detailed_ip_intel_makes_at_most_one_geoip_call():
    calls = []

    def fake_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        calls.append(safe_ip)
        time.sleep(0.02)
        return _make_ipwhois_payload(safe_ip)

    with patch.object(ingestor.subprocess, "run", return_value=_make_f2b_proc(BANNED_IPS)), \
         patch.object(ingestor.urllib.request, "urlopen", side_effect=lambda *a, **kw: _make_es_response()), \
         patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        info = ingestor.get_detailed_ip_intel(TARGET_IP)

    assert len(calls) == 1
    assert calls == [TARGET_IP]
    assert info["ip"] == TARGET_IP
    assert info["is_banned"] is False
    assert info["country"] == "Country-50"
    assert info["total_attacks"] == 42
    expected_keys = {
        "ip", "country", "country_code", "region", "city", "isp", "org", "as",
        "reverse_dns", "entity_type", "hosting", "proxy", "mobile",
        "total_attacks", "first_seen", "last_seen", "targets", "attack_types", "is_banned",
    }
    assert set(info.keys()) == expected_keys

    # Also verify membership detection when target IP is banned without extra GeoIP lookups
    calls.clear()
    with patch.object(ingestor.subprocess, "run", return_value=_make_f2b_proc(BANNED_IPS + [TARGET_IP])), \
         patch.object(ingestor.urllib.request, "urlopen", side_effect=lambda *a, **kw: _make_es_response()), \
         patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        info_banned = ingestor.get_detailed_ip_intel(TARGET_IP)

    assert len(calls) == 0  # TARGET_IP is now cached; banned IPs are never looked up
    assert info_banned["is_banned"] is True


def test_get_fail2ban_active_bans_cold_cache_parallel_speedup():
    lock = threading.Lock()
    in_flight = 0
    max_in_flight = 0
    calls = []

    def fake_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        nonlocal in_flight, max_in_flight
        with lock:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            calls.append(safe_ip)
        try:
            time.sleep(0.05)
            return _make_ipwhois_payload(safe_ip)
        finally:
            with lock:
                in_flight -= 1

    with patch.object(ingestor.subprocess, "run", return_value=_make_f2b_proc(BANNED_IPS)), \
         patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        t0 = time.perf_counter()
        bans = ingestor.get_fail2ban_active_bans()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert len(bans) == 20
    assert len(calls) == 20
    assert 1 < max_in_flight <= ingestor.GEOIP_MAX_WORKERS
    assert elapsed_ms < 250.0, f"Expected <250ms with bounded parallelism, got {elapsed_ms:.1f}ms"
    assert bans[0] == {"ip": "198.51.100.1", "jail": "sshd", "country": "Country-1"}


def test_get_fail2ban_active_bans_stall_respects_batch_budget(monkeypatch):
    # Use a fast-to-test budget while still verifying a 4s stall returns well under 5s
    monkeypatch.setattr(ingestor, "GEOIP_BATCH_BUDGET", 0.6)
    release_event = threading.Event()

    def stalled_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        # Simulate a 4s ipwho.is stall (unblocked cleanly on test teardown)
        release_event.wait(timeout=4.0)
        return None

    try:
        with patch.object(ingestor.subprocess, "run", return_value=_make_f2b_proc(BANNED_IPS)), \
             patch.object(ingestor, "_fetch_geoip_http", side_effect=stalled_fetch):
            t0 = time.perf_counter()
            bans = ingestor.get_fail2ban_active_bans()
            elapsed = time.perf_counter() - t0
    finally:
        release_event.set()

    assert len(bans) == 20
    assert elapsed < 1.5, f"Batch stall exceeded budget: {elapsed:.2f}s"
    assert all(b["country"] == "Unknown" and b["jail"] == "sshd" for b in bans)


def test_query_elasticsearch_threat_stats_deduplicates_and_batches():
    calls = []
    lock = threading.Lock()

    def fake_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        with lock:
            calls.append(safe_ip)
        time.sleep(0.05)
        return _make_ipwhois_payload(safe_ip)

    with patch.object(ingestor.subprocess, "run", return_value=_make_f2b_proc(BANNED_IPS)), \
         patch.object(ingestor.urllib.request, "urlopen", side_effect=lambda *a, **kw: _make_es_response(TOP_IPS)), \
         patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        t0 = time.perf_counter()
        stats = ingestor.query_elasticsearch_threat_stats()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # 20 banned + 15 top IPs with 10 overlap => 25 unique IPs
    assert len(calls) == 25
    assert elapsed_ms < 350.0, f"Expected bounded parallel batch <350ms, got {elapsed_ms:.1f}ms"
    assert stats["active_bans_count"] == 20
    assert len(stats["active_bans"]) == 20
    assert len(stats["top_ips"]) == 15
    assert sum(1 for item in stats["top_ips"] if item["is_banned"]) == 10
    assert stats["top_ips"][0]["country"] == "Country-1"


def test_concurrent_get_geoip_singleflight_and_thread_safety():
    calls = []
    lock = threading.Lock()
    barrier = threading.Barrier(12)

    def fake_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        with lock:
            calls.append(safe_ip)
        time.sleep(0.06)
        return _make_ipwhois_payload(safe_ip)

    results = []
    errors = []

    def worker():
        try:
            barrier.wait(timeout=2.0)
            results.append(ingestor.get_geoip("203.0.113.99"))
        except Exception as e:
            errors.append(e)

    with patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

    assert not errors
    assert len(calls) == 1, f"Expected 1 deduplicated HTTPS call, got {len(calls)}"
    assert len(results) == 12
    assert all(r["country"] == "Country-99" for r in results)

    # Ensure cache file is valid JSON and not corrupted
    ingestor.save_cache()
    with open(ingestor.CACHE_FILE, "r", encoding="utf-8") as f:
        disk_cache = json.load(f)
    assert "203.0.113.99" in disk_cache


def test_persistent_https_connection_reuse_and_stale_reconnect():
    created_conns = []

    class FakeHTTPSConnection:
        def __init__(self, host, port=443, timeout=None, context=None):
            assert host == "ipwho.is"
            assert port == 443
            self.host = host
            self.port = port
            self.timeout = timeout
            self.sock = None
            self.closed = False
            self.requests = []
            created_conns.append(self)

        def request(self, method, path, headers=None):
            assert method == "GET"
            assert headers.get("Connection") == "keep-alive"
            # Simulate server closing idle keep-alive socket on 3rd request
            if len(self.requests) == 2:
                raise http.client.RemoteDisconnected("Remote end closed connection")
            self.requests.append(path)

        def getresponse(self):
            ip = self.requests[-1].lstrip("/")
            resp = MagicMock()
            resp.status = 200
            resp.will_close = False
            resp.read.return_value = json.dumps(_make_ipwhois_payload(ip)).encode("utf-8")
            return resp

        def close(self):
            self.closed = True

    with patch.object(ingestor.http.client, "HTTPSConnection", FakeHTTPSConnection):
        r1 = ingestor.get_geoip("198.51.100.1")
        r2 = ingestor.get_geoip("198.51.100.2")
        # Both lookups on the same thread should reuse the single persistent HTTPSConnection
        assert len(created_conns) == 1
        assert r1["country"] == "Country-1"
        assert r2["country"] == "Country-2"

        # 3rd lookup triggers RemoteDisconnected on reused conn -> transparently reconnects once
        r3 = ingestor.get_geoip("198.51.100.3")
        assert len(created_conns) == 2
        assert created_conns[0].closed is True
        assert r3["country"] == "Country-3"


def test_negative_cache_ttl_recovers_after_expiry(monkeypatch):
    monkeypatch.setattr(ingestor, "GEOIP_NEGATIVE_CACHE_TTL", 0.15)
    attempts = {"count": 0}

    def flaky_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise TimeoutError("transient timeout")
        return _make_ipwhois_payload(safe_ip)

    with patch.object(ingestor, "_fetch_geoip_http", side_effect=flaky_fetch):
        first = ingestor.get_geoip("203.0.113.77")
        assert first["country"] == "Unknown"
        assert "203.0.113.77" not in ingestor.geoip_cache

        # Immediately retrying within negative TTL should hit negative cache (0 extra calls)
        second = ingestor.get_geoip("203.0.113.77")
        assert second["country"] == "Unknown"
        assert attempts["count"] == 1

        # After TTL expires, next call retries and succeeds
        time.sleep(0.2)
        third = ingestor.get_geoip("203.0.113.77")
        assert third["country"] == "Country-77"
        assert attempts["count"] == 2
        assert "203.0.113.77" in ingestor.geoip_cache


def test_atomic_debounced_cache_save(tmp_path, monkeypatch):
    monkeypatch.setattr(ingestor, "GEOIP_CACHE_SAVE_INTERVAL", 60.0)
    monkeypatch.setattr(ingestor, "_geoip_last_save_ts", time.monotonic() - 61.0)
    save_calls = []
    real_save = ingestor.save_cache

    def spy_save():
        save_calls.append(time.monotonic())
        real_save()

    with patch.object(ingestor, "save_cache", side_effect=spy_save), \
         patch.object(ingestor, "_fetch_geoip_http", side_effect=lambda ip, timeout=2.5: _make_ipwhois_payload(ip)):
        for i in range(1, 16):
            ingestor.get_geoip(f"198.51.100.{i}")

    # First miss triggers initial debounced save; remaining 14 within interval do not rewrite disk
    assert len(save_calls) == 1

    # Explicit save writes atomically and leaves no leftover temp files
    real_save()
    files = os.listdir(tmp_path)
    assert files == ["geoip_cache.json"]
    with open(ingestor.CACHE_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert len(data) == 15


def test_is_trusted_admin_active_and_kill_session_issue_zero_geoip_calls(monkeypatch):
    ss_output = (
        "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'ESTAB 0 0 192.0.2.10:22 203.0.113.10:51234 users:(("sshd",pid=4242,fd=4))\n'
    )
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = ss_output

    monkeypatch.setattr(ingestor, "trusted_ips", {"203.0.113.10"})
    geo_mock = MagicMock(side_effect=AssertionError("GeoIP must not be called!"))

    with patch.object(ingestor.subprocess, "run", return_value=proc), \
         patch.object(ingestor, "get_geoip", geo_mock), \
         patch.object(ingestor, "_fetch_geoip_http", geo_mock):
        active, admin_ip = ingestor.is_trusted_admin_active()
        assert active is True
        assert admin_ip == "203.0.113.10"

        # Exercise /kill-session POST handler directly
        handler = object.__new__(ingestor.ThreatApiHandler)
        handler.path = "/kill-session"
        body = json.dumps({"pid": 4242, "ban": False}).encode("utf-8")
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler._is_authorized = lambda: True
        sent = {}
        handler._send_json = lambda status, data: sent.update({"status": status, "data": data})

        fake_comm = MagicMock()
        fake_comm.__enter__.return_value.read.return_value = "sshd\n"
        with patch("builtins.open", return_value=fake_comm), \
             patch.object(ingestor.os, "kill") as kill_mock:
            handler.do_POST()

        kill_mock.assert_called_once_with(4242, ingestor.signal.SIGKILL)
        assert sent["status"] == 200
        assert sent["data"]["success"] is True

    assert geo_mock.call_count == 0


def test_get_active_ssh_sessions_and_log_enrichment_batch_unique_ips():
    ss_output = (
        "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'ESTAB 0 0 192.0.2.10:22 198.51.100.1:50001 users:(("sshd",pid=1001,fd=4))\n'
        'ESTAB 0 0 192.0.2.10:22 198.51.100.1:50002 users:(("sshd",pid=1002,fd=4))\n'
        'ESTAB 0 0 192.0.2.10:22 198.51.100.2:50003 users:(("sshd",pid=1003,fd=4))\n'
    )
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = ss_output

    calls = []
    lock = threading.Lock()

    def fake_fetch(safe_ip, timeout=ingestor.GEOIP_REQUEST_TIMEOUT):
        with lock:
            calls.append(safe_ip)
        time.sleep(0.03)
        return _make_ipwhois_payload(safe_ip)

    with patch.object(ingestor.subprocess, "run", return_value=proc), \
         patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        sessions = ingestor.get_active_ssh_sessions()

    assert len(sessions) == 3
    assert sorted(calls) == ["198.51.100.1", "198.51.100.2"]
    assert sessions[0]["country"] == "Country-1"
    assert sessions[2]["country"] == "Country-2"

    # Now verify batch log enrichment deduplicates across auth, fail2ban, and caddy lines
    calls.clear()
    docs = [
        ingestor.parse_auth_line("Dec 21 10:00:01 vps sshd[1]: Failed password for invalid user admin from 203.0.113.10 port 1234 ssh2", resolve_geo=False),
        ingestor.parse_auth_line("Dec 21 10:00:02 vps sshd[1]: Failed password for root from 203.0.113.10 port 1235 ssh2", resolve_geo=False),
        ingestor.parse_fail2ban_line("2026-12-21 10:00:03,123 fail2ban.actions [1]: NOTICE [sshd] Ban 203.0.113.11", resolve_geo=False),
        ingestor.parse_caddy_line(json.dumps({"status": 404, "ts": 1700000000, "request": {"remote_ip": "203.0.113.12:44321", "method": "GET", "uri": "/.env"}}), resolve_geo=False),
    ]
    assert all(d is not None for d in docs)
    assert len(calls) == 0  # resolve_geo=False deferred all GeoIP calls

    with patch.object(ingestor, "_fetch_geoip_http", side_effect=fake_fetch):
        ingestor.enrich_attack_docs(docs)

    assert sorted(calls) == ["203.0.113.10", "203.0.113.11", "203.0.113.12"]
    assert docs[0]["country"] == "Country-10"
    assert docs[1]["country"] == "Country-10"
    assert docs[2]["country"] == "Country-11"
    assert docs[3]["country"] == "Country-12"


def test_validate_ip_and_static_lookups_skip_https():
    fetch_mock = MagicMock(side_effect=AssertionError("HTTPS should not be called"))
    with patch.object(ingestor, "_fetch_geoip_http", fetch_mock):
        assert ingestor.get_geoip("127.0.0.1")["country"] == "Localhost"
        assert ingestor.get_geoip("10.0.0.5")["country"] == "Private Network"
        assert ingestor.get_geoip("192.168.1.1")["country"] == "Private Network"
        assert ingestor.get_geoip("fe80::1%eth0")["country_code"] == "UNK"
        assert ingestor.get_geoip("not-an-ip")["country_code"] == "UNK"
    assert fetch_mock.call_count == 0
