"""
Elastic Security Sentinel v3.0: Threat Intelligence, Host Intrusion & File Integrity Daemon.
- Ingests perimeter attacks (SSH brute force, Fail2Ban bans, Caddy web probes) into `server-attacks`.
- Ingests host intrusion events (Kernel Auditd triggers, File Integrity tampering, unauthorized SSH sessions, reverse shells) into `server-integrity-alerts`.
- Features real-time File Integrity Monitoring (FIM) for SSH keys, system auth, crontab, and webroots.
- Features active SSH session intruder detection and lethal process termination.
- Exposes high-speed JSON API on 127.0.0.1:9201.
"""

import atexit
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
import signal
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import dispatcher

ES_URL = "http://127.0.0.1:9200"
INDEX_NAME = "server-attacks"
INTEGRITY_INDEX = "server-integrity-alerts"

CACHE_FILE = "/root/elastic-security/geoip_cache.json"
STATE_FILE = "/root/elastic-security/ingestor_state.json"
TRUSTED_IPS_FILE = "/root/elastic-security/trusted_ips.json"
FIM_BASELINE_FILE = "/root/elastic-security/fim_baseline.json"
API_PORT = int(os.environ.get("SENTINEL_API_PORT", "9201"))
SENTINEL_API_TOKEN = os.environ.get("SENTINEL_API_TOKEN", "").strip()
ALLOW_LOCAL_NOAUTH = os.environ.get("SENTINEL_ALLOW_LOCAL_NOAUTH", "0") == "1"


def _validate_ip_str(raw: str) -> str:
    s = (raw or "").strip()
    if not s or "%" in s:
        return ""
    try:
        addr = ipaddress.ip_address(s)
        if getattr(addr, "scope_id", None):
            return ""
        return str(addr)
    except ValueError:
        return ""

# GeoIP lookup & concurrency controls (stdlib-only)
GEOIP_HOST = "ipwho.is"
GEOIP_REQUEST_TIMEOUT = 2.5
GEOIP_BATCH_BUDGET = 3.5
GEOIP_MAX_WORKERS = 8
GEOIP_NEGATIVE_CACHE_TTL = 60.0
GEOIP_CACHE_SAVE_INTERVAL = 30.0

# In-memory GeoIP cache & state
geoip_cache = {}
geoip_lock = threading.Lock()
_cache_io_lock = threading.Lock()
_geoip_negative_cache = {}
_geoip_inflight = {}
_geoip_cache_dirty = False
_geoip_last_save_ts = 0.0
_geoip_tls = threading.local()
_GEOIP_SSL_CONTEXT = ssl.create_default_context()

trusted_ips = set(filter(None, os.environ.get("TRUSTED_IPS", "127.0.0.1,::1").split(",")))
fim_baseline = {}
fim_lock = threading.Lock()

CRITICAL_SYSTEM_FILES = [
    "/root/.ssh/authorized_keys",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/caddy/Caddyfile",
]

WATCHED_DIRECTORIES = [
    d.strip()
    for d in os.environ.get("WATCHED_DIRECTORIES", "/etc/systemd/system,/etc/cron.d,/var/www").split(",")
    if d.strip()
]

MONITORED_EXTENSIONS = {
    ".php", ".phtml", ".php5", ".sh", ".py", ".pl", ".phar", ".env", ".sql", ".so", ".conf"
}


def load_cache():
    global geoip_cache, _geoip_cache_dirty
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                with geoip_lock:
                    geoip_cache = loaded
                    _geoip_cache_dirty = False
        except Exception as e:
            print(f"Error loading GeoIP cache: {e}")


def save_cache():
    global _geoip_cache_dirty, _geoip_last_save_ts
    with geoip_lock:
        snapshot = dict(geoip_cache)
        _geoip_cache_dirty = False
        _geoip_last_save_ts = time.monotonic()

    tmp_path = None
    try:
        with _cache_io_lock:
            cache_dir = os.path.dirname(CACHE_FILE) or "."
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=cache_dir,
                prefix=".geoip_cache_",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = tmp_file.name
                json.dump(snapshot, tmp_file)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_path, CACHE_FILE)
            tmp_path = None
    except Exception as e:
        print(f"Error saving GeoIP cache: {e}")
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _maybe_save_cache(force: bool = False):
    should_save = False
    now = time.monotonic()
    with geoip_lock:
        if _geoip_cache_dirty and (force or (now - _geoip_last_save_ts) >= GEOIP_CACHE_SAVE_INTERVAL):
            should_save = True
    if should_save:
        save_cache()


atexit.register(_maybe_save_cache, True)


def load_trusted_ips():
    global trusted_ips
    if os.path.exists(TRUSTED_IPS_FILE):
        try:
            with open(TRUSTED_IPS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    trusted_ips = set(data)
        except Exception as e:
            print(f"Error loading trusted IPs: {e}")
    else:
        save_trusted_ips()


def save_trusted_ips():
    try:
        with open(TRUSTED_IPS_FILE, "w", encoding="utf-8") as f:
            json.dump(list(trusted_ips), f, indent=2)
    except Exception as e:
        print(f"Error saving trusted IPs: {e}")


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading state: {e}")
    return {}


def save_state(state: dict):
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception as e:
        print(f"Error saving state: {e}")


def _geoip_fallback() -> dict:
    return {
        "country": "Unknown", "country_code": "UN", "city": "Unknown",
        "isp": "Unknown", "org": "Unknown", "as": "Unknown", "hosting": False,
        "proxy": False, "mobile": False, "entity_type": "Unknown Network",
    }


def _geoip_static_lookup(ip: str):
    """Returns a GeoIP dict immediately for local/private/invalid IPs, or None if external lookup is needed."""
    if not ip or ip in ("127.0.0.1", "localhost", "::1", "local"):
        return {
            "country": "Localhost", "country_code": "LOC", "city": "Local System",
            "isp": "Internal", "org": "Localhost", "as": "Local", "hosting": False,
            "proxy": False, "mobile": False, "entity_type": "Localhost",
        }
    if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
        return {
            "country": "Private Network", "country_code": "LAN", "city": "Internal",
            "isp": "Private", "org": "LAN", "as": "Private", "hosting": False,
            "proxy": False, "mobile": False, "entity_type": "Private Network",
        }
    safe_ip = _validate_ip_str(ip)
    if not safe_ip:
        return {
            "country": "Unknown", "country_code": "UNK", "city": "",
            "isp": "Unknown", "org": "Unknown", "as": "", "hosting": False,
            "proxy": False, "mobile": False, "entity_type": "Unknown",
        }
    return None


def _close_thread_geoip_conn():
    conn = getattr(_geoip_tls, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        _geoip_tls.conn = None


def _fetch_geoip_http(safe_ip: str, timeout: float = None) -> dict:
    """Fetches GeoIP JSON over a persistent thread-local HTTPS connection to https://ipwho.is/<ip>."""
    if timeout is None:
        timeout = GEOIP_REQUEST_TIMEOUT
    headers = {
        "User-Agent": "ElasticSentinel/3.0",
        "Connection": "keep-alive",
    }
    for attempt in range(2):
        conn = getattr(_geoip_tls, "conn", None)
        reused = conn is not None
        if conn is None:
            conn = http.client.HTTPSConnection(
                GEOIP_HOST,
                443,
                timeout=timeout,
                context=_GEOIP_SSL_CONTEXT,
            )
            _geoip_tls.conn = conn
        else:
            conn.timeout = timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    pass

        try:
            conn.request("GET", f"/{safe_ip}", headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            will_close = getattr(resp, "will_close", False)
            if will_close or status >= 500:
                _close_thread_geoip_conn()
            if status != 200:
                return None
            return json.loads(raw.decode("utf-8"))
        except (http.client.HTTPException, OSError):
            _close_thread_geoip_conn()
            if reused and attempt == 0:
                continue
            raise
        except Exception:
            _close_thread_geoip_conn()
            raise
    return None


def _parse_geoip_payload(data: dict):
    if not isinstance(data, dict) or data.get("success") is not True:
        return None
    conn_info = data.get("connection") or {}
    sec_info = data.get("security") or {}
    isp_str = conn_info.get("isp", "")
    org_str = conn_info.get("org", "")
    as_str = str(conn_info.get("asn", ""))
    is_hosting = bool(sec_info.get("hosting", False))
    is_proxy = bool(sec_info.get("proxy", False) or sec_info.get("vpn", False) or sec_info.get("tor", False))
    is_mobile = False
    country_code = data.get("country_code", "")
    region_name = data.get("region", "")
    reverse_dns = conn_info.get("domain", "")

    if is_proxy:
        entity_type = "🔒 VPN / Anonymizer Proxy"
    elif is_hosting:
        entity_type = "🏢 Data Center / Cloud Hosting (Bot / Scraper Infrastructure)"
    elif is_mobile:
        entity_type = "📱 Mobile Cellular Network"
    elif any(
        term in (isp_str + " " + org_str).lower()
        for term in ["comcast", "spectrum", "verizon", "att", "telecom", "broadband", "fiber", "residential"]
    ):
        entity_type = "🏠 Residential Broadband (Home Router / ISP Subscriber)"
    else:
        entity_type = "🏢 Business / Enterprise Network"

    return {
        "country": data.get("country", "Unknown"),
        "country_code": country_code or "UN",
        "region": region_name or "Unknown",
        "city": data.get("city", "Unknown"),
        "isp": isp_str or "Unknown",
        "org": org_str or isp_str or "Unknown",
        "as": as_str or "Unknown",
        "reverse_dns": reverse_dns or "None",
        "hosting": is_hosting,
        "proxy": is_proxy,
        "mobile": is_mobile,
        "entity_type": entity_type,
    }


def _check_geoip_caches_locked(ip: str):
    """Must be called with geoip_lock held. Returns cached dict or None."""
    if ip in geoip_cache:
        return geoip_cache[ip]
    neg = _geoip_negative_cache.get(ip)
    if neg is not None:
        fallback_val, expires_at = neg
        if time.monotonic() < expires_at:
            return fallback_val
        del _geoip_negative_cache[ip]
    return None


def get_geoip(ip: str, timeout: float = None) -> dict:
    global _geoip_cache_dirty
    if timeout is None:
        timeout = GEOIP_REQUEST_TIMEOUT
    static_res = _geoip_static_lookup(ip)
    if static_res is not None:
        return static_res

    safe_ip = _validate_ip_str(ip)
    if not safe_ip:
        return _geoip_static_lookup("")  # unreachable, keeps validation explicit

    if timeout <= 0:
        return _geoip_fallback()

    wait_event = None
    is_owner = False
    with geoip_lock:
        cached = _check_geoip_caches_locked(ip)
        if cached is not None:
            return cached
        existing_event = _geoip_inflight.get(safe_ip)
        if existing_event is not None:
            wait_event = existing_event
        else:
            wait_event = threading.Event()
            _geoip_inflight[safe_ip] = wait_event
            is_owner = True

    if not is_owner:
        wait_event.wait(timeout=max(0.05, timeout))
        with geoip_lock:
            cached = _check_geoip_caches_locked(ip)
            if cached is not None:
                return cached
        return _geoip_fallback()

    res = None
    try:
        data = _fetch_geoip_http(safe_ip, timeout=timeout)
        res = _parse_geoip_payload(data)
    except Exception as e:
        print(f"GeoIP lookup failed for {ip}: {e}")
    finally:
        with geoip_lock:
            if res is not None:
                geoip_cache[ip] = res
                _geoip_negative_cache.pop(ip, None)
                _geoip_cache_dirty = True
            else:
                fallback = _geoip_fallback()
                _geoip_negative_cache[ip] = (fallback, time.monotonic() + GEOIP_NEGATIVE_CACHE_TTL)
            _geoip_inflight.pop(safe_ip, None)
            wait_event.set()

    if res is not None:
        _maybe_save_cache()
        return res
    return _geoip_fallback()


def resolve_geoip_batch(
    ips,
    timeout: float = None,
    budget: float = None,
    max_workers: int = None,
) -> dict:
    """Resolves GeoIP for an iterable of IPs with deduplication, bounded concurrency, and a wall-clock budget."""
    if timeout is None:
        timeout = GEOIP_REQUEST_TIMEOUT
    if budget is None:
        budget = GEOIP_BATCH_BUDGET
    if max_workers is None:
        max_workers = GEOIP_MAX_WORKERS
    results = {}
    to_fetch = []
    seen = set()

    for ip in ips:
        if ip in seen:
            continue
        seen.add(ip)

        static_res = _geoip_static_lookup(ip)
        if static_res is not None:
            results[ip] = static_res
            continue

        with geoip_lock:
            cached = _check_geoip_caches_locked(ip)
        if cached is not None:
            results[ip] = cached
            continue

        to_fetch.append(ip)

    if not to_fetch:
        return results

    if budget <= 0:
        for ip in to_fetch:
            results[ip] = _geoip_fallback()
        return results

    deadline = time.monotonic() + budget
    worker_count = max(1, min(int(max_workers), len(to_fetch)))
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="geoip")

    def _worker(target_ip: str) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _geoip_fallback()
        return get_geoip(target_ip, timeout=min(timeout, max(0.1, remaining)))

    future_to_ip = {executor.submit(_worker, ip): ip for ip in to_fetch}
    try:
        remaining = max(0.0, deadline - time.monotonic())
        done, not_done = concurrent.futures.wait(future_to_ip.keys(), timeout=remaining)
        for fut in done:
            ip = future_to_ip[fut]
            try:
                results[ip] = fut.result()
            except Exception:
                results[ip] = _geoip_fallback()
        for fut in not_done:
            fut.cancel()
            ip = future_to_ip[fut]
            results[ip] = _geoip_fallback()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    _maybe_save_cache()
    return results


def init_elasticsearch_indices():
    # 1. Perimeter Attacks Index
    attack_mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "attacker_ip": {"type": "keyword"},
                "country": {"type": "keyword"},
                "country_code": {"type": "keyword"},
                "city": {"type": "keyword"},
                "isp": {"type": "keyword"},
                "service": {"type": "keyword"},
                "attack_type": {"type": "keyword"},
                "target": {"type": "keyword"},
                "target_port": {"type": "integer"},
                "action_taken": {"type": "keyword"},
                "banned": {"type": "boolean"},
                "raw_log": {"type": "text"},
            }
        }
    }
    # 2. Host Integrity & Intrusion Alerts Index
    integrity_mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event_type": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "target_path": {"type": "keyword"},
                "action": {"type": "keyword"},
                "user": {"type": "keyword"},
                "ip": {"type": "keyword"},
                "process": {"type": "keyword"},
                "details": {"type": "text"},
                "hash_before": {"type": "keyword"},
                "hash_after": {"type": "keyword"},
            }
        }
    }

    for idx, mapping in [(INDEX_NAME, attack_mapping), (INTEGRITY_INDEX, integrity_mapping)]:
        try:
            req = urllib.request.Request(
                f"{ES_URL}/{idx}",
                data=json.dumps(mapping).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT",
            )
            with urllib.request.urlopen(req) as resp:
                print(f"Created Elasticsearch index: {idx}")
        except urllib.error.HTTPError as e:
            if e.code == 400 and "resource_already_exists_exception" in e.read().decode():
                pass
            else:
                print(f"Error creating ES index {idx}: {e}")
        except Exception as e:
            print(f"Elasticsearch connection error for {idx}: {e}")


def bulk_index_docs(docs: list, index_name: str = INDEX_NAME):
    if not docs:
        return
    payload = ""
    for doc in docs:
        payload += json.dumps({"index": {"_index": index_name}}) + "\n"
        payload += json.dumps(doc) + "\n"

    try:
        req = urllib.request.Request(
            f"{ES_URL}/_bulk",
            data=payload.encode("utf-8"),
            headers={"Content-Type": "application/x-ndjson"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            pass
    except Exception as e:
        print(f"Error bulk indexing to {index_name}: {e}")


# ---------------- File Integrity Monitoring (FIM) ----------------

def compute_sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def _get_cached_sha256(baseline: dict, path: str, st: os.stat_result):
    if not baseline:
        return None
    base_entry = baseline.get(path)
    if (
        isinstance(base_entry, dict)
        and "inode" in base_entry
        and "sha256" in base_entry
        and base_entry.get("mtime") == st.st_mtime
        and base_entry.get("size") == st.st_size
        and base_entry.get("inode") == st.st_ino
    ):
        return base_entry["sha256"]
    return None


def take_fim_snapshot(baseline: dict = None) -> dict:
    """Takes a lightweight snapshot of mtime, size, inode, and SHA256 of watched files.

    When *baseline* is provided and a file's mtime, size, and inode all match the
    stored baseline entry, the stored SHA256 digest is reused without reading the
    file from disk.
    """
    snapshot = {}

    # Critical System Files
    for p in CRITICAL_SYSTEM_FILES:
        if os.path.isfile(p):
            try:
                st = os.stat(p)
                cached_sha = _get_cached_sha256(baseline, p, st)
                sha = cached_sha if cached_sha is not None else compute_sha256(p)
                snapshot[p] = {
                    "mtime": st.st_mtime,
                    "size": st.st_size,
                    "inode": st.st_ino,
                    "sha256": sha,
                }
            except Exception:
                pass

    # Watched Web & System Directories
    for root_dir in WATCHED_DIRECTORIES:
        if not os.path.isdir(root_dir):
            continue
        try:
            for root, dirs, files in os.walk(root_dir):
                # Filter out heavy cache, storage & git folders
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor", "cache", "storage", "tmp", ".system_generated")]
                is_system_dir = ("/etc/systemd" in root) or ("/etc/cron" in root)
                for f in files:
                    ext = os.path.splitext(f)[1].lower()
                    if is_system_dir or ext in MONITORED_EXTENSIONS:
                        file_path = os.path.join(root, f)
                        try:
                            st = os.stat(file_path)
                            cached_sha = _get_cached_sha256(baseline, file_path, st)
                            if cached_sha is not None:
                                sha = cached_sha
                            else:
                                sha = compute_sha256(file_path) if st.st_size < 20 * 1024 * 1024 else ""
                            snapshot[file_path] = {
                                "mtime": st.st_mtime,
                                "size": st.st_size,
                                "inode": st.st_ino,
                                "sha256": sha,
                            }
                        except Exception:
                            pass
        except Exception as e:
            print(f"Error scanning {root_dir}: {e}")

    return snapshot


def load_or_init_fim_baseline():
    global fim_baseline
    with fim_lock:
        if os.path.exists(FIM_BASELINE_FILE):
            try:
                with open(FIM_BASELINE_FILE, "r", encoding="utf-8") as f:
                    fim_baseline = json.load(f)
                    print(f"Loaded FIM baseline with {len(fim_baseline)} monitored files.")
                    return
            except Exception as e:
                print(f"Error loading FIM baseline: {e}")

        print("Generating initial FIM baseline snapshot...")
        fim_baseline = take_fim_snapshot()
        try:
            with open(FIM_BASELINE_FILE, "w", encoding="utf-8") as f:
                json.dump(fim_baseline, f)
            print(f"Saved FIM baseline with {len(fim_baseline)} files.")
        except Exception as e:
            print(f"Error saving FIM baseline: {e}")


def fim_scan_once():
    """Performs a single FIM scan against the current baseline and dispatches any alerts."""
    global fim_baseline
    with fim_lock:
        baseline_snapshot = fim_baseline.copy()

    current = take_fim_snapshot(baseline=baseline_snapshot)
    alerts = []
    admin_active, admin_ip = is_trusted_admin_active()

    with fim_lock:
        # 1. Check for Deleted Files
        for path, base_info in list(fim_baseline.items()):
            if path not in current:
                is_crit = path in CRITICAL_SYSTEM_FILES
                if is_crit and admin_active:
                    severity = "LOW"
                    event_type = "admin_maintenance"
                    details = f"🔧 Admin Maintenance: File {path} was removed during authorized SSH session from {admin_ip}."
                else:
                    severity = "CRITICAL" if is_crit else "MEDIUM"
                    event_type = "file_tampered" if is_crit else "web_file_deleted"
                    details = f"🚨 CRITICAL TAMPERING: System file {path} was removed!" if is_crit else f"File {path} was deleted."

                alerts.append({
                    "@timestamp": datetime.now(timezone.utc).isoformat(),
                    "event_type": event_type,
                    "severity": severity,
                    "target_path": path,
                    "action": "DELETED",
                    "user": "root" if admin_active else "unknown",
                    "ip": admin_ip if admin_active else "local",
                    "process": "ssh_session" if admin_active else "unknown",
                    "details": details,
                    "hash_before": base_info.get("sha256", ""),
                    "hash_after": "",
                })
                del fim_baseline[path]
            else:
                # 2. Check for Modified Files
                curr_info = current[path]
                metadata_changed = (
                    curr_info["mtime"] != base_info.get("mtime")
                    or curr_info["size"] != base_info.get("size")
                    or curr_info["inode"] != base_info.get("inode")
                )
                if metadata_changed:
                    base_sha = base_info.get("sha256", "")
                    if curr_info["sha256"] and curr_info["sha256"] != base_sha:
                        is_crit = path in CRITICAL_SYSTEM_FILES
                        if is_crit and admin_active:
                            severity = "LOW"
                            event_type = "admin_maintenance"
                            details = f"🔧 Admin Maintenance: {path} was modified during authorized SSH session from {admin_ip}."
                        else:
                            severity = "CRITICAL" if is_crit else "HIGH"
                            event_type = "file_tampered" if is_crit else "web_file_modified"
                            details = f"🚨 CRITICAL TAMPERING: {path} was modified!" if is_crit else f"Code file {path} was modified."

                        alerts.append({
                            "@timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": event_type,
                            "severity": severity,
                            "target_path": path,
                            "action": "MODIFIED",
                            "user": "root" if admin_active else "unknown",
                            "ip": admin_ip if admin_active else "local",
                            "process": "ssh_session" if admin_active else "unknown",
                            "details": details,
                            "hash_before": base_sha,
                            "hash_after": curr_info["sha256"],
                        })
                        fim_baseline[path] = curr_info
                    elif curr_info["sha256"] == base_sha:
                        fim_baseline[path] = curr_info

        # 3. Check for New Created Files
        for path, curr_info in current.items():
            if path not in fim_baseline:
                # Only files created in critical system paths are CRITICAL persistence tampering
                is_crit = (path in CRITICAL_SYSTEM_FILES) or any(path.startswith(sd) for sd in ["/etc/systemd/system", "/etc/cron.d", "/root/.ssh"])
                if is_crit and admin_active:
                    severity = "LOW"
                    event_type = "admin_maintenance"
                    details = f"🔧 Admin Maintenance: New file {path} created during authorized SSH session from {admin_ip}."
                else:
                    severity = "CRITICAL" if is_crit else "HIGH"
                    event_type = "system_file_created" if is_crit else "code_file_created"
                    details = f"🚨 CRITICAL PERSISTENCE TAMPERING: New file {path} created in system directory!" if is_crit else f"Code file created in project directory: {path}"

                alerts.append({
                    "@timestamp": datetime.now(timezone.utc).isoformat(),
                    "event_type": event_type,
                    "severity": severity,
                    "target_path": path,
                    "action": "CREATED",
                    "user": "root" if admin_active else "unknown",
                    "ip": admin_ip if admin_active else "local",
                    "process": "ssh_session" if admin_active else "unknown",
                    "details": details,
                    "hash_before": "",
                    "hash_after": curr_info.get("sha256", ""),
                })
                fim_baseline[path] = curr_info

    if alerts:
        bulk_index_docs(alerts, index_name=INTEGRITY_INDEX)
        with open(FIM_BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(fim_baseline, f)
        for a in alerts:
            if a.get("severity") == "CRITICAL":
                threading.Thread(target=dispatcher.emergency_lockdown, args=(a,), daemon=True).start()


def fim_monitor_loop():
    """Background thread checking file integrity every 15 seconds."""
    while True:
        time.sleep(15)
        try:
            fim_scan_once()
        except Exception as e:
            print(f"Error in fim_monitor_loop: {e}")


# ---------------- Active SSH Sessions & Intrusion Watchdog ----------------

def get_active_ssh_sessions_raw() -> list:
    """Returns established SSH sessions with PID, remote IP, port, user, and is_trusted flag (no GeoIP)."""
    sessions = []
    try:
        res = subprocess.run(["ss", "-tnp", "(", "sport", "=", ":22", ")"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "ESTAB" in line:
                    matches = re.findall(r"(\d+\.\d+\.\d+\.\d+):(\d+)", line)
                    m_pid = re.search(r"pid=(\d+)", line)
                    if len(matches) >= 2 and m_pid:
                        # Second match is the remote peer client (first is local 192.0.2.10:22)
                        remote_ip = matches[1][0]
                        remote_port = int(matches[1][1])
                        pid = int(m_pid.group(1))

                        user = "root"
                        try:
                            with open(f"/proc/{pid}/cmdline", "rb") as f:
                                cmd = f.read().decode("utf-8", errors="ignore")
                                m_user = re.search(r"sshd:\s*(\w+)", cmd)
                                if m_user:
                                    user = m_user.group(1)
                        except Exception:
                            pass

                        is_trusted = remote_ip in trusted_ips
                        sessions.append({
                            "pid": pid,
                            "remote_ip": remote_ip,
                            "remote_port": remote_port,
                            "user": user,
                            "is_trusted": is_trusted,
                        })
    except Exception as e:
        print(f"Error getting active SSH sessions: {e}")
    return sessions


def get_active_ssh_sessions() -> list:
    """Returns established SSH sessions with PID, remote IP, location, and is_trusted flag."""
    raw_sessions = get_active_ssh_sessions_raw()
    if not raw_sessions:
        return []
    geo_map = resolve_geoip_batch([s["remote_ip"] for s in raw_sessions])
    sessions = []
    for s in raw_sessions:
        geo = geo_map.get(s["remote_ip"], _geoip_fallback())
        sessions.append({
            "pid": s["pid"],
            "remote_ip": s["remote_ip"],
            "remote_port": s["remote_port"],
            "user": s["user"],
            "is_trusted": s["is_trusted"],
            "country": geo.get("country", "Unknown"),
            "city": geo.get("city", "Unknown"),
            "isp": geo.get("isp", "Unknown"),
            "entity_type": geo.get("entity_type", "Unknown"),
        })
    return sessions


def is_trusted_admin_active() -> tuple:
    """
    Checks if there is an active SSH session from a trusted administrator IP (e.g. 203.0.113.10)
    and that NO untrusted SSH session is simultaneously present.
    Returns (True, admin_ip) if authorized admin is actively working, else (False, "").
    """
    try:
        sessions = get_active_ssh_sessions_raw()
        trusted = [s["remote_ip"] for s in sessions if s["is_trusted"] and s["remote_ip"] not in ("192.0.2.10", "127.0.0.1", "::1")]
        untrusted = [s["remote_ip"] for s in sessions if not s["is_trusted"]]

        # If ANY untrusted IP is currently connected via SSH, NEVER suppress!
        if untrusted:
            return False, ""

        if trusted:
            return True, trusted[0]
    except Exception:
        pass
    return False, ""


seen_untrusted_sessions = set()

def session_watchdog_loop():
    """Alerts immediately if an untrusted IP establishes an active SSH session."""
    global seen_untrusted_sessions
    while True:
        time.sleep(8)
        try:
            sessions = get_active_ssh_sessions()
            current_untrusted = set()
            for s in sessions:
                if not s["is_trusted"]:
                    key = f"{s['remote_ip']}_{s['pid']}"
                    current_untrusted.add(key)
                    if key not in seen_untrusted_sessions:
                        seen_untrusted_sessions.add(key)
                        alert = {
                            "@timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": "unauthorized_session",
                            "severity": "CRITICAL",
                            "target_path": f"SSH Port 22 (PID {s['pid']})",
                            "action": "DETECTED",
                            "user": s["user"],
                            "ip": s["remote_ip"],
                            "process": "sshd",
                            "details": f"🚨 INTRUDER ALERT: Active SSH session from UNTRUSTED IP {s['remote_ip']} ({s['city']}, {s['country']} - {s['isp']}) with PID {s['pid']}!",
                        }
                        bulk_index_docs([alert], index_name=INTEGRITY_INDEX)
                        print(f"Logged unauthorized SSH session alert for {s['remote_ip']}")
                        threading.Thread(target=dispatcher.emergency_lockdown, args=(alert,), daemon=True).start()
            seen_untrusted_sessions = current_untrusted
        except Exception as e:
            print(f"Error in session_watchdog_loop: {e}")


# ---------------- Reverse Shell Watchdog ----------------

def web_worker_watchdog_loop():
    """Detects and kills any shell spawned by www-data or caddy."""
    bad_shells = {"sh", "bash", "dash", "zsh", "python", "python3", "perl", "nc", "ncat", "netcat", "socat"}
    web_users = {"www-data", "caddy"}

    while True:
        time.sleep(5)
        try:
            res = subprocess.run(["ps", "-eo", "pid,ppid,user,comm,args"], capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                for line in res.stdout.splitlines()[1:]:
                    parts = line.strip().split(None, 4)
                    if len(parts) >= 4:
                        pid_str, ppid_str, user, comm = parts[0], parts[1], parts[2], parts[3]
                        args = parts[4] if len(parts) > 4 else ""
                        if user in web_users and comm in bad_shells:
                            # 0. Ignore defunct/zombie processes (already terminated, not active shells)
                            if "<defunct>" in args or "<defunct>" in line:
                                continue

                            # 1. Ignore processes whose parent is cron or systemd (scheduled system maintenance)
                            parent_comm = ""
                            try:
                                with open(f"/proc/{ppid_str}/comm", "r") as f:
                                    parent_comm = f.read().strip().lower()
                            except Exception:
                                pass

                            if parent_comm in ("cron", "crond", "systemd"):
                                continue

                            # 2. Ignore background jobs spawned by CLI PHP / Pelican queue worker (artisan queue:work)
                            if parent_comm in ("php", "php8.3", "artisan"):
                                parent_cmdline = ""
                                try:
                                    with open(f"/proc/{ppid_str}/cmdline", "r", errors="ignore") as f:
                                        parent_cmdline = f.read().lower()
                                except Exception:
                                    pass
                                if any(legit in parent_cmdline for legit in ["artisan", "queue:work", "pelican", "schedule:run"]):
                                    continue

                            # 3. Whitelist legitimate artisan / scheduled php web tasks and known API scripts
                            is_legit = any(legit in args for legit in [
                                "artisan", "php", "composer", "node", "npm", "enshrouded/api.py"
                            ])
                            if is_legit:
                                continue

                            pid = int(pid_str)
                            try:
                                os.kill(pid, signal.SIGKILL)
                                killed = True
                            except Exception:
                                killed = False

                            alert = {
                                "@timestamp": datetime.now(timezone.utc).isoformat(),
                                "event_type": "reverse_shell_detected",
                                "severity": "CRITICAL",
                                "target_path": f"PID {pid} ({comm})",
                                "action": "TERMINATED" if killed else "DETECTED",
                                "user": user,
                                "ip": "local",
                                "process": comm,
                                "details": f"🚨 REVERSE SHELL NEUTRALIZED: Web process '{user}' (parent: {parent_comm or ppid_str}) spawned '{comm}' ({args})! Auto-killed with SIGKILL.",
                            }
                            bulk_index_docs([alert], index_name=INTEGRITY_INDEX)
                            print(f"Terminated reverse shell PID {pid} ({comm}) from {user}!")
                            threading.Thread(target=dispatcher.emergency_lockdown, args=(alert,), daemon=True).start()
        except Exception as e:
            print(f"Error in web_worker_watchdog_loop: {e}")


# ---------------- User Registration Watcher ----------------

def fetch_registered_users() -> list:
    """Queries MariaDB webapp.users using batch CLI mode."""
    cmd = [
        "mariadb", "-u", os.environ.get("APP_DB_USER", "app_user"), f"-p{os.environ.get('APP_DB_PASS', 'CHANGE_ME')}",
        "-e", f"SELECT id, gamertag, real_name, email, created_at FROM {os.environ.get('APP_DB_NAME', 'app_db')}.users ORDER BY id ASC;",
        "--batch"
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return []
        lines = res.stdout.strip().splitlines()
        if not lines:
            return []
        headers = lines[0].split("\t")
        users = []
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) == len(headers):
                row = dict(zip(headers, parts))
                try:
                    row["id"] = int(row["id"])
                except Exception:
                    pass
                users.append(row)
        return users
    except Exception as e:
        print(f"Error querying webapp users: {e}")
        return []


def user_registration_watcher_loop():
    """Polls MariaDB webapp.users for new registrations every 10 seconds."""
    state = load_state()
    last_id = state.get("last_registered_user_id", 0)

    # Initialize last_registered_user_id on first boot if not set
    if last_id == 0:
        current_users = fetch_registered_users()
        if current_users:
            max_id = max(u["id"] for u in current_users)
            state["last_registered_user_id"] = max_id
            save_state(state)
            print(f"User registration watcher baseline set at user ID #{max_id}")

    while True:
        time.sleep(10)
        try:
            state = load_state()
            last_id = state.get("last_registered_user_id", 0)
            users = fetch_registered_users()
            new_users = [u for u in users if u["id"] > last_id]
            for u in new_users:
                print(f"🎮 Detected new registered user: #{u['id']} {u['gamertag']} ({u['email']})")
                dispatcher.send_registration_alert(u)
                if u["id"] > last_id:
                    last_id = u["id"]
                    state["last_registered_user_id"] = last_id
                    save_state(state)
        except Exception as e:
            print(f"Error in user_registration_watcher_loop: {e}")


# ---------------- Log Parsing (Perimeter & Kernel Audit) ----------------

def parse_auth_line(line: str, resolve_geo: bool = True) -> dict:
    line = line.strip()
    if not line:
        return None

    now_year = datetime.now().year
    m_date = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)", line)
    if m_date:
        try:
            dt = datetime.strptime(f"{now_year} {m_date.group(1)}", "%Y %b %d %H:%M:%S")
            ts_str = dt.replace(tzinfo=timezone.utc).isoformat()
        except Exception:
            ts_str = datetime.now(timezone.utc).isoformat()
    else:
        m_iso = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", line)
        ts_str = (m_iso.group(1) + "Z") if m_iso else datetime.now(timezone.utc).isoformat()

    # 1. Failed password for invalid user
    m = re.search(r"Failed password for invalid user (\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)", line)
    if m:
        ip = m.group(2)
        geo = get_geoip(ip) if resolve_geo else _geoip_fallback()
        return {
            "@timestamp": ts_str, "attacker_ip": ip, "country": geo["country"],
            "country_code": geo["country_code"], "city": geo["city"], "isp": geo["isp"],
            "service": "sshd", "attack_type": "ssh_bruteforce", "target": f"SSH: invalid user '{m.group(1)}'",
            "target_port": 22, "action_taken": "AUTH_FAILED", "banned": False, "raw_log": line,
        }

    # 2. Failed password for legitimate user
    m = re.search(r"Failed password for (\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)", line)
    if m:
        ip = m.group(2)
        geo = get_geoip(ip) if resolve_geo else _geoip_fallback()
        return {
            "@timestamp": ts_str, "attacker_ip": ip, "country": geo["country"],
            "country_code": geo["country_code"], "city": geo["city"], "isp": geo["isp"],
            "service": "sshd", "attack_type": "ssh_bruteforce", "target": f"SSH: user '{m.group(1)}'",
            "target_port": 22, "action_taken": "AUTH_FAILED", "banned": False, "raw_log": line,
        }

    # 3. Invalid user probing
    m = re.search(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)", line)
    if m:
        ip = m.group(2)
        geo = get_geoip(ip) if resolve_geo else _geoip_fallback()
        return {
            "@timestamp": ts_str, "attacker_ip": ip, "country": geo["country"],
            "country_code": geo["country_code"], "city": geo["city"], "isp": geo["isp"],
            "service": "sshd", "attack_type": "ssh_scan", "target": f"SSH: probe user '{m.group(1)}'",
            "target_port": 22, "action_taken": "USER_UNKNOWN", "banned": False, "raw_log": line,
        }

    return None


def parse_fail2ban_line(line: str, resolve_geo: bool = True) -> dict:
    line = line.strip()
    if not line:
        return None

    m = re.search(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*\[(\w+)\]\s+(Ban|Restore|Unban)\s+(\d+\.\d+\.\d+\.\d+)", line)
    if m:
        ts_str = m.group(1).replace(" ", "T") + "Z"
        jail = m.group(2)
        action = m.group(3)
        ip = m.group(4)
        geo = get_geoip(ip) if resolve_geo else _geoip_fallback()
        return {
            "@timestamp": ts_str, "attacker_ip": ip, "country": geo["country"],
            "country_code": geo["country_code"], "city": geo["city"], "isp": geo["isp"],
            "service": f"fail2ban-{jail}", "attack_type": "fail2ban_ban" if action == "Ban" else "fail2ban_unban",
            "target": f"Jail: {jail}", "target_port": 22, "action_taken": action.upper(),
            "banned": (action == "Ban"), "raw_log": line,
        }
    return None


def parse_caddy_line(line: str, resolve_geo: bool = True) -> dict:
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        data = json.loads(line)
        status = data.get("status", 200)
        if status in (400, 401, 403, 404, 405, 500):
            req = data.get("request", {})
            remote_ip = req.get("remote_ip", "") or req.get("client_ip", "")
            if ":" in remote_ip:
                remote_ip = remote_ip.split(":")[0]

            uri = req.get("uri", "")
            ts = data.get("ts", time.time())
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)

            is_probe = any(x in uri.lower() for x in [
                ".env", "wp-login", "wp-admin", "xmlrpc", "phpmyadmin", ".git",
                "admin", "setup", "install", "shell", ".aws", "config", "swagger", "api/v1", ".php"
            ])
            attack_type = "web_exploit_probe" if is_probe else f"http_{status}_anomaly"

            geo = get_geoip(remote_ip) if resolve_geo else _geoip_fallback()
            return {
                "@timestamp": dt.isoformat(), "attacker_ip": remote_ip, "country": geo["country"],
                "country_code": geo["country_code"], "city": geo["city"], "isp": geo["isp"],
                "service": "caddy-http", "attack_type": attack_type, "target": f"HTTP {req.get('method', 'GET')} {uri}",
                "target_port": 443, "action_taken": f"HTTP_{status}", "banned": False, "raw_log": line,
            }
    except Exception:
        pass
    return None


def enrich_attack_docs(docs: list) -> list:
    """Batch-resolves GeoIP for all unique attacker IPs across parsed perimeter log docs."""
    if not docs:
        return docs
    geo_map = resolve_geoip_batch([d["attacker_ip"] for d in docs if "attacker_ip" in d])
    for d in docs:
        ip = d.get("attacker_ip")
        if ip is not None:
            geo = geo_map.get(ip, _geoip_fallback())
            d["country"] = geo.get("country", "Unknown")
            d["country_code"] = geo.get("country_code", "UN")
            d["city"] = geo.get("city", "Unknown")
            d["isp"] = geo.get("isp", "Unknown")
    return docs


def parse_audit_line(line: str) -> dict:
    """Parses Linux Kernel Auditd log for persistence tampering rules."""
    line = line.strip()
    if not line or "key=" not in line:
        return None

    m_key = re.search(r'key="([^"]+)"', line)
    if not m_key:
        return None

    key = m_key.group(1)
    if key in ("ssh_keys_tamper", "passwd_tamper", "shadow_tamper", "sudoers_tamper", "cron_tamper", "systemd_tamper"):
        m_comm = re.search(r'comm="([^"]+)"', line)
        m_exe = re.search(r'exe="([^"]+)"', line)
        m_pid = re.search(r'pid=(\d+)', line)
        m_name = re.search(r'name="([^"]+)"', line)

        comm = m_comm.group(1) if m_comm else "unknown"
        exe = m_exe.group(1) if m_exe else "unknown"
        pid = m_pid.group(1) if m_pid else "0"
        target = m_name.group(1) if m_name else key

        admin_active, admin_ip = is_trusted_admin_active()

        return {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "admin_audit" if admin_active else "auditd_alert",
            "severity": "LOW" if admin_active else "CRITICAL",
            "target_path": target,
            "action": "DETECTED",
            "user": "root",
            "ip": admin_ip if admin_active else "local",
            "process": f"{comm} (PID {pid})",
            "details": f"🔧 Admin Audit: Process '{exe}' (PID {pid}) modified '{target}' during authorized SSH session from {admin_ip}." if admin_active else f"🛡️ Kernel Audit Alert '{key}': Process '{exe}' (PID {pid}) attempted modification on '{target}'.",
            "hash_before": "",
            "hash_after": "",
        }
    return None


def tail_logs_loop():
    auth_file = "/var/log/auth.log"
    fail2ban_file = "/var/log/fail2ban.log"
    caddy_file = "/var/log/caddy/access.log"
    audit_file = "/var/log/audit/audit.log"

    def open_at_end(path):
        if os.path.exists(path):
            f = open(path, "r", encoding="utf-8", errors="ignore")
            f.seek(0, os.SEEK_END)
            return f
        return None

    f_auth = open_at_end(auth_file)
    f_f2b = open_at_end(fail2ban_file)
    f_caddy = open_at_end(caddy_file)
    f_audit = open_at_end(audit_file)

    while True:
        docs = []
        integrity_docs = []

        if f_audit:
            while True:
                line = f_audit.readline()
                if not line:
                    break
                d = parse_audit_line(line)
                if d:
                    integrity_docs.append(d)

        if integrity_docs:
            bulk_index_docs(integrity_docs, index_name=INTEGRITY_INDEX)
            for a in integrity_docs:
                if a.get("severity") == "CRITICAL":
                    threading.Thread(target=dispatcher.emergency_lockdown, args=(a,), daemon=True).start()

        if f_auth:
            while True:
                line = f_auth.readline()
                if not line:
                    break
                d = parse_auth_line(line, resolve_geo=False)
                if d:
                    docs.append(d)

        if f_f2b:
            while True:
                line = f_f2b.readline()
                if not line:
                    break
                d = parse_fail2ban_line(line, resolve_geo=False)
                if d:
                    docs.append(d)

        if f_caddy:
            while True:
                line = f_caddy.readline()
                if not line:
                    break
                d = parse_caddy_line(line, resolve_geo=False)
                if d:
                    docs.append(d)

        if docs:
            enrich_attack_docs(docs)
            bulk_index_docs(docs, index_name=INDEX_NAME)

        time.sleep(2)


# ---------------- Elastic Queries & Stats ----------------

def get_fail2ban_banned_ips() -> list:
    """Returns raw list of currently banned IP strings from Fail2Ban without GeoIP lookups."""
    ips = []
    try:
        proc = subprocess.run(["fail2ban-client", "status", "sshd"], capture_output=True, text=True, timeout=4)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "Banned IP list:" in line:
                    ips.extend(line.split("Banned IP list:")[1].strip().split())
    except Exception as e:
        print(f"Error checking Fail2ban bans: {e}")
    return ips


def get_fail2ban_active_bans() -> list:
    ips = get_fail2ban_banned_ips()
    if not ips:
        return []
    geo_map = resolve_geoip_batch(ips)
    return [
        {"ip": ip, "jail": "sshd", "country": geo_map.get(ip, _geoip_fallback()).get("country", "Unknown")}
        for ip in ips
    ]


def query_elasticsearch_threat_stats() -> dict:
    banned_ips = get_fail2ban_banned_ips()
    banned_set = set(banned_ips)
    stats = {
        "total_attacks": 0,
        "attacks_24h": 0,
        "active_bans_count": len(banned_ips),
        "top_ips": [],
        "top_targets": [],
        "top_countries": [],
        "recent_feed": [],
        "active_bans": [],
    }

    top_ip_buckets = []

    # Aggregations query
    query = {
        "size": 0,
        "aggs": {
            "total_count": {"value_count": {"field": "@timestamp"}},
            "attacks_24h": {"filter": {"range": {"@timestamp": {"gte": "now-24h"}}}},
            "top_ips": {"terms": {"field": "attacker_ip", "size": 15}},
            "top_targets": {"terms": {"field": "target", "size": 10}},
            "top_countries": {"terms": {"field": "country", "size": 10}},
        }
    }
    try:
        req = urllib.request.Request(
            f"{ES_URL}/{INDEX_NAME}/_search",
            data=json.dumps(query).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
            stats["total_attacks"] = data.get("hits", {}).get("total", {}).get("value", 0)
            aggs = data.get("aggregations", {})
            stats["attacks_24h"] = aggs.get("attacks_24h", {}).get("doc_count", 0)

            top_ip_buckets = aggs.get("top_ips", {}).get("buckets", [])

            for b in aggs.get("top_targets", {}).get("buckets", []):
                stats["top_targets"].append({"target": b["key"], "count": b["doc_count"]})

            for b in aggs.get("top_countries", {}).get("buckets", []):
                stats["top_countries"].append({"country": b["key"], "count": b["doc_count"]})
    except Exception as e:
        print(f"Error fetching stats from Elasticsearch: {e}")

    # Deduplicate and resolve all unique IPs across active bans and top attackers in one bounded parallel batch
    all_ips = list(dict.fromkeys(banned_ips + [b["key"] for b in top_ip_buckets]))
    geo_map = resolve_geoip_batch(all_ips) if all_ips else {}

    stats["active_bans"] = [
        {"ip": ip, "jail": "sshd", "country": geo_map.get(ip, _geoip_fallback()).get("country", "Unknown")}
        for ip in banned_ips
    ]
    stats["active_bans_count"] = len(stats["active_bans"])

    for b in top_ip_buckets:
        ip = b["key"]
        stats["top_ips"].append({
            "ip": ip,
            "count": b["doc_count"],
            "country": geo_map.get(ip, _geoip_fallback()).get("country", "Unknown"),
            "is_banned": ip in banned_set,
        })

    # Fetch recent feed
    feed_query = {
        "size": 35,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"match_all": {}}
    }
    try:
        req = urllib.request.Request(
            f"{ES_URL}/{INDEX_NAME}/_search",
            data=json.dumps(feed_query).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            feed_data = json.loads(resp.read().decode())
            for hit in feed_data.get("hits", {}).get("hits", []):
                stats["recent_feed"].append(hit.get("_source", {}))
    except Exception as e:
        print(f"Error fetching recent feed: {e}")

    return stats


def query_integrity_alerts(limit: int = 30) -> list:
    """Queries recent host integrity and intruder alerts from Elasticsearch."""
    alerts = []
    feed_query = {
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"match_all": {}}
    }
    try:
        req = urllib.request.Request(
            f"{ES_URL}/{INTEGRITY_INDEX}/_search",
            data=json.dumps(feed_query).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode())
            for hit in data.get("hits", {}).get("hits", []):
                alerts.append(hit.get("_source", {}))
    except Exception as e:
        print(f"Error fetching integrity alerts: {e}")
    return alerts


def get_detailed_ip_intel(ip: str) -> dict:
    geo = get_geoip(ip)
    es_query = {
        "size": 0,
        "query": {"term": {"attacker_ip": ip}},
        "aggs": {
            "targets": {"terms": {"field": "target", "size": 15}},
            "attack_types": {"terms": {"field": "attack_type", "size": 10}},
            "first_seen": {"min": {"field": "@timestamp"}},
            "last_seen": {"max": {"field": "@timestamp"}}
        }
    }
    hits_count = 0
    targets_breakdown = []
    types_breakdown = []
    first_seen = "Unknown"
    last_seen = "Unknown"

    try:
        req = urllib.request.Request(
            f"{ES_URL}/{INDEX_NAME}/_search",
            data=json.dumps(es_query).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            res_data = json.loads(resp.read().decode())
            hits_count = res_data.get("hits", {}).get("total", {}).get("value", 0)
            aggs = res_data.get("aggregations", {})

            for b in aggs.get("targets", {}).get("buckets", []):
                targets_breakdown.append({"target": b["key"], "count": b["doc_count"]})
            for b in aggs.get("attack_types", {}).get("buckets", []):
                types_breakdown.append({"type": b["key"], "count": b["doc_count"]})

            fs = aggs.get("first_seen", {}).get("value_as_string")
            ls = aggs.get("last_seen", {}).get("value_as_string")
            if fs:
                first_seen = fs[:19].replace("T", " ")
            if ls:
                last_seen = ls[:19].replace("T", " ")
    except Exception as e:
        print(f"Error querying detailed IP intel for {ip}: {e}")

    active_bans = set(get_fail2ban_banned_ips())
    is_banned = ip in active_bans

    return {
        "ip": ip,
        "country": geo.get("country", "Unknown"),
        "country_code": geo.get("country_code", "UN"),
        "region": geo.get("region", "Unknown"),
        "city": geo.get("city", "Unknown"),
        "isp": geo.get("isp", "Unknown"),
        "org": geo.get("org", geo.get("isp", "Unknown")),
        "as": geo.get("as", "Unknown"),
        "reverse_dns": geo.get("reverse_dns", "None"),
        "entity_type": geo.get("entity_type", "Unknown Network"),
        "hosting": geo.get("hosting", False),
        "proxy": geo.get("proxy", False),
        "mobile": geo.get("mobile", False),
        "total_attacks": hits_count,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "targets": targets_breakdown,
        "attack_types": types_breakdown,
        "is_banned": is_banned,
    }


def execute_traceroute(ip: str) -> str:
    clean_ip = re.sub(r"[^0-9\.]", "", ip.strip())
    if not clean_ip:
        return "Invalid IP address."
    try:
        proc = subprocess.run(
            ["traceroute", "-n", "-m", "16", "-q", "1", "-w", "1", clean_ip],
            capture_output=True,
            text=True,
            timeout=18,
        )
        return proc.stdout.strip() or proc.stderr.strip() or "No route output."
    except subprocess.TimeoutExpired:
        return f"Traceroute to {clean_ip} timed out after 18 seconds."
    except Exception as e:
        return f"Traceroute error: {e}"


# ---------------- HTTP API Server ----------------

class ThreatApiHandler(http.server.BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def _is_authorized(self) -> bool:
        """Requires X-Sentinel-Token / Bearer token whenever SENTINEL_API_TOKEN is configured,
        and refuses unauthenticated access by default unless SENTINEL_ALLOW_LOCAL_NOAUTH=1."""
        if not SENTINEL_API_TOKEN:
            return ALLOW_LOCAL_NOAUTH
        provided = (self.headers.get("X-Sentinel-Token") or "").strip()
        if not provided:
            auth = (self.headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
        return bool(provided) and hmac.compare_digest(provided, SENTINEL_API_TOKEN)

    def do_GET(self):
        if not self._is_authorized():
            self._send_json(401, {"error": "Unauthorized: set SENTINEL_API_TOKEN and pass X-Sentinel-Token header."})
            return
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/stats":
            stats = query_elasticsearch_threat_stats()
            self._send_json(200, stats)

        elif parsed.path == "/ip-info":
            ip = params.get("ip", [""])[0].strip()
            if ip:
                info = get_detailed_ip_intel(ip)
                self._send_json(200, info)
            else:
                self._send_json(400, {"error": "Missing IP parameter"})

        elif parsed.path == "/traceroute":
            ip = params.get("ip", [""])[0].strip()
            if ip:
                route_text = execute_traceroute(ip)
                self._send_json(200, {"ip": ip, "traceroute": route_text})
            else:
                self._send_json(400, {"error": "Missing IP parameter"})

        elif parsed.path == "/active-sessions":
            sessions = get_active_ssh_sessions()
            self._send_json(200, {"sessions": sessions, "trusted_ips": list(trusted_ips)})

        elif parsed.path == "/integrity-status":
            sessions = get_active_ssh_sessions()
            alerts = query_integrity_alerts(limit=30)
            self._send_json(200, {
                "watched_files_count": len(fim_baseline),
                "watched_directories": WATCHED_DIRECTORIES,
                "critical_files": CRITICAL_SYSTEM_FILES,
                "active_sessions": sessions,
                "trusted_ips": list(trusted_ips),
                "recent_alerts": alerts,
            })

        elif parsed.path == "/alert-config":
            cfg = dispatcher.get_safe_config()
            self._send_json(200, {"config": cfg})

        elif parsed.path == "/registered-users":
            users = fetch_registered_users()
            self._send_json(200, {"users": users, "total": len(users)})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if not self._is_authorized():
            self._send_json(401, {"error": "Unauthorized: set SENTINEL_API_TOKEN and pass X-Sentinel-Token header."})
            return
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
        try:
            payload = json.loads(body)
        except Exception:
            payload = {}

        ip = _validate_ip_str(payload.get("ip", ""))

        if self.path == "/ban" and ip:
            res = subprocess.run(["fail2ban-client", "set", "sshd", "banip", ip], capture_output=True, text=True)
            ok = res.returncode == 0
            self._send_json(200 if ok else 400, {"success": ok, "output": res.stdout.strip() or res.stderr.strip()})

        elif self.path == "/unban" and ip:
            res = subprocess.run(["fail2ban-client", "set", "sshd", "unbanip", ip], capture_output=True, text=True)
            ok = res.returncode == 0
            self._send_json(200 if ok else 400, {"success": ok, "output": res.stdout.strip() or res.stderr.strip()})

        elif self.path == "/auto-ban":
            threshold = int(payload.get("threshold", 50))
            stats = query_elasticsearch_threat_stats()
            banned_now = []
            for item in stats.get("top_ips", []):
                if item["count"] >= threshold and not item.get("is_banned", False):
                    target_ip = item["ip"]
                    subprocess.run(["fail2ban-client", "set", "sshd", "banip", target_ip], capture_output=True)
                    banned_now.append(target_ip)
            self._send_json(200, {"success": True, "banned_ips": banned_now, "count": len(banned_now)})

        elif self.path == "/kill-session":
            pid = int(payload.get("pid", 0))
            ban = bool(payload.get("ban", False))
            target_ip = _validate_ip_str(payload.get("ip", ""))
            killed = False
            msg = ""

            if pid > 1:
                # Verify PID belongs to an active SSH session before sending SIGKILL
                active_ssh_pids = {
                    int(s["pid"]) for s in get_active_ssh_sessions_raw() if str(s.get("pid", "")).isdigit()
                }
                proc_comm = ""
                try:
                    with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as cf:
                        proc_comm = cf.read().strip()
                except Exception:
                    proc_comm = ""

                if pid not in active_ssh_pids or "sshd" not in proc_comm.lower():
                    self._send_json(403, {"success": False, "message": f"Refused: PID {pid} is not an active sshd session."})
                    return

                try:
                    os.kill(pid, signal.SIGKILL)
                    killed = True
                    msg = f"SSH session PID {pid} killed with SIGKILL."
                except Exception as e:
                    msg = f"Failed to kill PID {pid}: {e}"

            if ban and target_ip:
                subprocess.run(["fail2ban-client", "set", "sshd", "banip", target_ip], capture_output=True)
                msg += f" IP {target_ip} banned on Fail2Ban firewall."

            self._send_json(200 if killed else 400, {"success": killed, "message": msg})

        elif self.path == "/trust-ip":
            action = payload.get("action", "add")
            if ip:
                if action == "add":
                    trusted_ips.add(ip)
                    save_trusted_ips()
                    self._send_json(200, {"success": True, "trusted_ips": list(trusted_ips)})
                elif action == "remove":
                    trusted_ips.discard(ip)
                    save_trusted_ips()
                    self._send_json(200, {"success": True, "trusted_ips": list(trusted_ips)})
                else:
                    self._send_json(400, {"error": "Invalid action"})
            else:
                self._send_json(400, {"error": "Missing IP parameter"})

        elif self.path == "/rebaseline-fim":
            global fim_baseline
            new_baseline = take_fim_snapshot()
            with fim_lock:
                fim_baseline = new_baseline
                with open(FIM_BASELINE_FILE, "w", encoding="utf-8") as f:
                    json.dump(fim_baseline, f)
                watched_count = len(fim_baseline)
            self._send_json(200, {"success": True, "watched_files_count": watched_count})

        elif self.path == "/update-alert-config":
            current_cfg = dispatcher.load_config()
            for key in ["enabled", "smtp_host", "smtp_port", "smtp_user", "alert_email", "registration_email", "auto_shutdown_on_critical"]:
                if key in payload:
                    current_cfg[key] = payload[key]
            if payload.get("smtp_pass"):
                current_cfg["smtp_pass"] = payload["smtp_pass"].strip().replace(" ", "")
            if "sms_gateways" in payload and isinstance(payload["sms_gateways"], list):
                current_cfg["sms_gateways"] = payload["sms_gateways"]

            dispatcher.save_config(current_cfg)
            self._send_json(200, {"success": True, "config": dispatcher.get_safe_config()})

        elif self.path == "/test-alert":
            test_type = payload.get("type", "all")
            res = dispatcher.send_test_alert(test_type)
            self._send_json(200, {"success": True, "results": res})

        elif self.path == "/send-registrations-summary":
            users = fetch_registered_users()
            ok = dispatcher.send_initial_registrations_summary(users)
            self._send_json(200, {"success": ok, "count": len(users)})

        elif self.path == "/notify-registration":
            user_data = payload.get("user") or payload
            if user_data.get("gamertag"):
                threading.Thread(target=dispatcher.send_registration_alert, args=(user_data,), daemon=True).start()
                try:
                    uid = int(user_data.get("id", 0))
                    if uid > 0:
                        st = load_state()
                        if uid > st.get("last_registered_user_id", 0):
                            st["last_registered_user_id"] = uid
                            save_state(st)
                except Exception:
                    pass
                self._send_json(200, {"success": True, "message": "Alert queued"})
            else:
                self._send_json(400, {"error": "Missing user data"})
        else:
            self.send_response(400)
            self.end_headers()

    def _send_json(self, status: int, data: dict):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_api_server():
    server = ThreadedHTTPServer(("127.0.0.1", API_PORT), ThreatApiHandler)
    server.serve_forever()


def main():
    load_cache()
    load_trusted_ips()
    init_elasticsearch_indices()
    load_or_init_fim_baseline()

    # 1. Start Log Tailer (auth.log, fail2ban.log, access.log, audit.log)
    t_tail = threading.Thread(target=tail_logs_loop, daemon=True)
    t_tail.start()

    # 2. Start File Integrity Monitor (every 15s)
    t_fim = threading.Thread(target=fim_monitor_loop, daemon=True)
    t_fim.start()

    # 3. Start Active SSH Session Watchdog (every 8s)
    t_session = threading.Thread(target=session_watchdog_loop, daemon=True)
    t_session.start()

    # 4. Start Reverse Shell / Web Process Watchdog (every 5s)
    t_web = threading.Thread(target=web_worker_watchdog_loop, daemon=True)
    t_web.start()

    # 5. Start User Registration Watcher (every 10s)
    t_reg = threading.Thread(target=user_registration_watcher_loop, daemon=True)
    t_reg.start()

    print(f"Elastic Security Sentinel v3.0 listening on 127.0.0.1:{API_PORT}...")
    start_api_server()


if __name__ == "__main__":
    main()
