"""
Remote Operations Manager for Linux VPS.
Executes authenticated remote commands via SSH (reboot, service restarts, server metrics).
"""

import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple


class RemoteOps:

    def __init__(self, ssh_target: str = "vps"):
        self.ssh_target = ssh_target

    def run_ssh(self, remote_command: str, timeout: int = 12, stdin_data: Optional[str] = None) -> Tuple[bool, str]:
        """Runs a remote command via SSH using the configured OpenSSH batch identity."""
        try:
            cmd = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "StrictHostKeyChecking=accept-new",
                self.ssh_target,
                remote_command,
            ]
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
            output = proc.stdout.strip() if proc.stdout else proc.stderr.strip()
            return (proc.returncode == 0, output)
        except subprocess.TimeoutExpired:
            return (False, "SSH command timed out.")
        except Exception as e:
            return (False, f"SSH execution error: {e}")

    def reboot_server(self) -> Tuple[bool, str]:
        """
        Triggers an operating system reboot on the VPS.
        Uses a short delayed background subshell so SSH exits cleanly.
        """
        reboot_cmd = "(sleep 1 && systemctl reboot) >/dev/null 2>&1 &"
        ok, out = self.run_ssh(reboot_cmd, timeout=8)
        if ok or "Closed" in out or "Connection to" in out or out == "":
            return (True, "Reboot command dispatched successfully to server.")
        return (False, out)

    def restart_web_stack(self) -> Tuple[bool, str]:
        """Restarts Caddy web server and PHP 8.3 FPM."""
        cmd = "systemctl restart caddy php8.3-fpm"
        ok, out = self.run_ssh(cmd, timeout=15)
        if ok:
            return (True, "Caddy web server & PHP 8.3-FPM restarted successfully.")
        return (False, out or "Failed to restart web stack.")

    def restart_database(self) -> Tuple[bool, str]:
        """Restarts MariaDB service."""
        cmd = "systemctl restart mariadb"
        ok, out = self.run_ssh(cmd, timeout=15)
        if ok:
            return (True, "MariaDB database restarted successfully.")
        return (False, out or "Failed to restart MariaDB.")

    def get_server_stats(self) -> Optional[Dict[str, str]]:
        """
        Fetches live server metrics:
        Uptime, CPU load averages, cores, RAM used/total/avail, and Disk used/total/avail.
        """
        cmd = "uptime; echo '---MEM---'; free -m; echo '---DISK---'; df -h /; echo '---EXTRA---'; nproc; ss -t state established 2>/dev/null | grep -v 'Recv-Q' | wc -l; uname -r"
        ok, raw = self.run_ssh(cmd, timeout=8)
        if not ok or not raw:
            return None

        stats = {
            "uptime": "--",
            "load": "--",
            "load_1m": "--",
            "load_5m": "--",
            "load_15m": "--",
            "cpu_cores": "8",
            "cpu_pct": "--",
            "ram_used": "--",
            "ram_total": "--",
            "ram_avail": "--",
            "ram_free": "--",
            "ram_cache": "--",
            "ram_pct": "--",
            "disk_used": "--",
            "disk_total": "--",
            "disk_avail": "--",
            "disk_pct": "--",
            "connections": "--",
            "kernel": "--",
        }

        try:
            parts = raw.split("---MEM---")
            uptime_part = parts[0].strip()
            rest = parts[1].split("---DISK---")
            mem_part = rest[0].strip()
            rest2 = rest[1].split("---EXTRA---")
            disk_part = rest2[0].strip()
            extra_part = rest2[1].strip() if len(rest2) > 1 else ""

            # Parse uptime and load
            if "load average:" in uptime_part:
                load_sub = uptime_part.split("load average:")[1].strip()
                stats["load"] = load_sub
                load_items = [x.strip() for x in load_sub.split(",")]
                if len(load_items) >= 3:
                    stats["load_1m"] = load_items[0]
                    stats["load_5m"] = load_items[1]
                    stats["load_15m"] = load_items[2]

            if "up " in uptime_part:
                up_match = re.search(r"up\s+(.*?),\s+\d+\s+user", uptime_part)
                if up_match:
                    stats["uptime"] = up_match.group(1).strip()

            # Parse memory (MB)
            mem_lines = mem_part.splitlines()
            for line in mem_lines:
                if line.startswith("Mem:"):
                    m_cols = line.split()
                    if len(m_cols) >= 3:
                        total_mb = int(m_cols[1])
                        used_mb = int(m_cols[2])
                        free_mb = int(m_cols[3]) if len(m_cols) >= 4 else 0
                        cache_mb = int(m_cols[5]) if len(m_cols) >= 6 else 0
                        avail_mb = int(m_cols[6]) if len(m_cols) >= 7 else free_mb

                        stats["ram_total"] = f"{total_mb / 1024:.1f} GB" if total_mb > 1024 else f"{total_mb} MB"
                        stats["ram_used"] = f"{used_mb / 1024:.1f} GB" if used_mb > 1024 else f"{used_mb} MB"
                        stats["ram_avail"] = f"{avail_mb / 1024:.1f} GB" if avail_mb > 1024 else f"{avail_mb} MB"
                        stats["ram_free"] = f"{free_mb / 1024:.1f} GB" if free_mb > 1024 else f"{free_mb} MB"
                        stats["ram_cache"] = f"{cache_mb / 1024:.1f} GB" if cache_mb > 1024 else f"{cache_mb} MB"
                        pct = round((used_mb / total_mb) * 100) if total_mb > 0 else 0
                        stats["ram_pct"] = f"{pct}%"

            # Parse disk
            disk_lines = disk_part.splitlines()
            if len(disk_lines) >= 2:
                d_cols = disk_lines[1].split()
                if len(d_cols) >= 5:
                    stats["disk_total"] = f"{d_cols[1]}B" if not d_cols[1].endswith("B") else d_cols[1]
                    stats["disk_used"] = f"{d_cols[2]}B" if not d_cols[2].endswith("B") else d_cols[2]
                    stats["disk_avail"] = f"{d_cols[3]}B" if not d_cols[3].endswith("B") else d_cols[3]
                    stats["disk_pct"] = d_cols[4]

            # Parse extra (nproc, connections, kernel)
            if extra_part:
                extra_lines = extra_part.splitlines()
                if len(extra_lines) >= 1 and extra_lines[0].strip().isdigit():
                    cores = int(extra_lines[0].strip())
                    stats["cpu_cores"] = str(cores)
                    try:
                        load_val = float(stats["load_1m"])
                        cpu_pct = min(100, round((load_val / cores) * 100))
                        stats["cpu_pct"] = f"{cpu_pct}%"
                    except Exception:
                        pass
                if len(extra_lines) >= 2:
                    stats["connections"] = extra_lines[1].strip()
                if len(extra_lines) >= 3:
                    stats["kernel"] = extra_lines[2].strip()

            return stats
        except Exception as e:
            print(f"Error parsing server stats: {e}")
            return None

    @staticmethod
    def _validate_ip(ip: str) -> Optional[str]:
        """Strictly validates bare IPv4 or IPv6 addresses (rejecting scoped IPv6 % suffixes)."""
        import ipaddress
        s = (ip or "").strip()
        if not s or "%" in s:
            return None
        try:
            addr = ipaddress.ip_address(s)
            if getattr(addr, "scope_id", None):
                return None
            return str(addr)
        except ValueError:
            return None

    def _call_sentinel(
        self,
        path: str,
        method: str = "GET",
        payload: Optional[Dict[str, Any]] = None,
        timeout: int = 10,
    ) -> Tuple[bool, str]:
        """Calls the VPS-local Sentinel API (127.0.0.1:9201) over SSH stdin.
        Neither the Sentinel token nor request payload ever appears in local or remote argv."""
        import json
        import os

        token = os.environ.get("SENTINEL_API_TOKEN", "").strip()
        req_spec = {
            "url": f"http://127.0.0.1:9201{path}",
            "method": method.upper(),
            "payload": payload,
            "token": token,
        }
        static_py_cmd = (
            "python3 -c \""
            "import json, os, sys, urllib.request; "
            "s = json.loads(sys.stdin.read()); "
            "tok = s.get('token') or os.environ.get('SENTINEL_API_TOKEN', ''); "
            "hdrs = {'Content-Type': 'application/json'}; "
            "tok and hdrs.update({'X-Sentinel-Token': tok}); "
            "body = json.dumps(s['payload']).encode() if s['payload'] is not None else (b'{}' if s['method']=='POST' else None); "
            "req = urllib.request.Request(s['url'], data=body, headers=hdrs, method=s['method']); "
            "print(urllib.request.urlopen(req, timeout=18).read().decode())\""
        )
        return self.run_ssh(static_py_cmd, timeout=timeout, stdin_data=json.dumps(req_spec))

    def get_threat_intelligence(self) -> Optional[Dict[str, Any]]:
        """
        Fetches live security intelligence from the Elasticsearch Sentinel on VPS.
        Returns total attacks, 24h attacks, active bans, top attacking IPs, and target breakdown.
        """
        import json
        ok, out = self._call_sentinel("/stats", method="GET", timeout=8)
        if ok and out:
            try:
                return json.loads(out)
            except Exception as e:
                print(f"Error parsing threat intelligence JSON: {e}")
        return None

    def ban_attacker_ip(self, ip: str) -> Tuple[bool, str]:
        """Bans an IP address using Fail2ban via the authenticated Sentinel API."""
        import json
        clean_ip = self._validate_ip(ip)
        if not clean_ip:
            return (False, f"Invalid IP address: {ip}")
        ok, out = self._call_sentinel("/ban", method="POST", payload={"ip": clean_ip}, timeout=8)
        if ok and out:
            try:
                data = json.loads(out)
                return (bool(data.get("success")), data.get("output") or f"IP {clean_ip} banned successfully.")
            except Exception:
                return (True, out)
        return (False, out or f"Failed to ban IP {clean_ip}.")

    def unban_attacker_ip(self, ip: str) -> Tuple[bool, str]:
        """Unbans an IP address in Fail2ban via the authenticated Sentinel API."""
        import json
        clean_ip = self._validate_ip(ip)
        if not clean_ip:
            return (False, f"Invalid IP address: {ip}")
        ok, out = self._call_sentinel("/unban", method="POST", payload={"ip": clean_ip}, timeout=8)
        if ok and out:
            try:
                data = json.loads(out)
                return (bool(data.get("success")), data.get("output") or f"IP {clean_ip} unbanned successfully.")
            except Exception:
                return (True, out)
        return (False, out or f"Failed to unban IP {clean_ip}.")

    def get_ip_info(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Fetches deep threat intelligence, GeoIP, ISP, ASN, entity classification,
        and target history for a specific IP.
        """
        import json
        clean_ip = self._validate_ip(ip)
        if not clean_ip:
            return None
        ok, out = self._call_sentinel(f"/ip-info?ip={clean_ip}", method="GET", timeout=9)
        if ok and out:
            try:
                return json.loads(out)
            except Exception as e:
                print(f"Error parsing ip-info JSON for {clean_ip}: {e}")
        return None

    def traceroute_ip(self, ip: str) -> Tuple[bool, str]:
        """
        Executes a traceroute directly from the VPS towards the given IP.
        Returns (success, traceroute_output_string).
        """
        import json
        clean_ip = self._validate_ip(ip)
        if not clean_ip:
            return (False, f"Invalid IP address: {ip}")
        ok, out = self._call_sentinel(f"/traceroute?ip={clean_ip}", method="GET", timeout=22)
        if ok and out:
            try:
                data = json.loads(out)
                return (True, data.get("traceroute", "No route data."))
            except Exception:
                return (True, out)
        return (False, out or "Traceroute failed or timed out.")

    def auto_ban_offenders(self, threshold: int = 50) -> Tuple[bool, List[str], str]:
        """
        Auto-bans all attackers in Elasticsearch with >= threshold attempts.
        """
        import json
        ok, out = self._call_sentinel("/auto-ban", method="POST", payload={"threshold": int(threshold)}, timeout=12)
        if ok and out:
            try:
                data = json.loads(out)
                banned = data.get("banned_ips", [])
                return (True, banned, f"Successfully banned {len(banned)} IPs with >= {threshold} attacks.")
            except Exception as e:
                return (False, [], f"Error parsing auto-ban response: {e}")
        return (False, [], out or "Auto-ban request failed.")

    def get_resource_breakdown(self, res_type: str) -> Optional[Dict[str, Any]]:
        """
        Fetches detailed diagnostic breakdown for a specific hardware resource:
        'cpu' -> loads, core model, top processes by %cpu, container usage
        'ram' -> free/used/avail breakdown, top processes by RSS, container memory
        'disk' -> root filesystem, top directory usage, docker disk breakdown
        """
        import json
        clean_type = res_type.lower().strip()
        if clean_type not in ("cpu", "ram", "disk"):
            clean_type = "cpu"
        cmd = f"python3 /usr/local/bin/server_resource_inspector.py {clean_type}"
        ok, out = self.run_ssh(cmd, timeout=15)
        if ok and out:
            try:
                return json.loads(out)
            except Exception as e:
                print(f"Error parsing resource breakdown JSON: {e}")
        return None

    def get_integrity_status(self) -> Optional[Dict[str, Any]]:
        """
        Fetches active SSH sessions, watched files count, and recent integrity/intruder alerts.
        """
        import json
        ok, out = self._call_sentinel("/integrity-status", method="GET", timeout=9)
        if ok and out:
            try:
                return json.loads(out)
            except Exception as e:
                print(f"Error parsing integrity status JSON: {e}")
        return None

    def kill_ssh_session(self, pid: int, ip: str = "", ban: bool = False) -> Tuple[bool, str]:
        """
        Terminates an SSH session process with SIGKILL and optionally bans the IP in Fail2Ban.
        """
        import json
        clean_ip = self._validate_ip(ip) if ip else ""
        if ip and not clean_ip:
            return (False, f"Invalid IP address: {ip}")
        ok, out = self._call_sentinel(
            "/kill-session",
            method="POST",
            payload={"pid": int(pid), "ip": clean_ip or "", "ban": bool(ban)},
            timeout=8,
        )
        if ok and out:
            try:
                data = json.loads(out)
                return (data.get("success", False), data.get("message", "Session terminated."))
            except Exception:
                return (True, out)
        return (False, out or "Failed to kill session.")

    def trust_ip_address(self, ip: str, action: str = "add") -> Tuple[bool, str]:
        """
        Adds or removes an administrator IP from the trusted sessions list.
        """
        import json
        clean_ip = self._validate_ip(ip)
        if not clean_ip:
            return (False, f"Invalid IP address: {ip}")
        clean_action = "remove" if action == "remove" else "add"
        ok, out = self._call_sentinel(
            "/trust-ip",
            method="POST",
            payload={"ip": clean_ip, "action": clean_action},
            timeout=8,
        )
        if ok and out:
            try:
                data = json.loads(out)
                return (data.get("success", False), f"IP {clean_ip} updated in trusted list.")
            except Exception:
                return (True, out)
        return (False, out or "Failed to update trusted IP.")

    def rebaseline_fim(self) -> Tuple[bool, str]:
        """
        Recomputes the File Integrity Monitoring baseline snapshot after legitimate deployments.
        """
        import json
        ok, out = self._call_sentinel("/rebaseline-fim", method="POST", timeout=15)
        if ok and out:
            try:
                data = json.loads(out)
                return (data.get("success", False), f"FIM baseline re-indexed with {data.get('watched_files_count', 0)} files.")
            except Exception:
                return (True, out)
        return (False, out or "Failed to rebaseline FIM.")

    def get_alert_config(self) -> Optional[Dict[str, Any]]:
        """Fetches the current Alert & Notification configuration."""
        import json
        ok, out = self._call_sentinel("/alert-config", method="GET", timeout=8)
        if ok and out:
            try:
                data = json.loads(out)
                return data.get("config", {})
            except Exception as e:
                print(f"Error parsing alert config JSON: {e}")
        return None

    def update_alert_config(self, cfg_update: Dict[str, Any]) -> Tuple[bool, str]:
        """Updates alert configuration (SMTP pass, emails, auto-shutdown)."""
        import json
        ok, out = self._call_sentinel("/update-alert-config", method="POST", payload=cfg_update, timeout=8)
        if ok and out:
            try:
                data = json.loads(out)
                if data.get("success"):
                    return (True, "Alert configuration updated successfully.")
            except Exception:
                pass
        return (False, out or "Failed to update alert config.")

    def test_alert(self, test_type: str = "all") -> Tuple[bool, Dict[str, Any]]:
        """Triggers a test email and/or SMS dispatch."""
        import json
        ok, out = self._call_sentinel("/test-alert", method="POST", payload={"type": test_type}, timeout=20)
        if ok and out:
            try:
                data = json.loads(out)
                return (data.get("success", False), data.get("results", {}))
            except Exception:
                pass
        return (False, {"error": out or "Test alert request failed."})

    def send_registrations_summary(self) -> Tuple[bool, str]:
        """Emails a complete table of current website user registrations."""
        import json
        ok, out = self._call_sentinel("/send-registrations-summary", method="POST", timeout=15)
        if ok and out:
            try:
                data = json.loads(out)
                if data.get("success"):
                    return (True, f"Summary email of {data.get('count', 0)} registered users sent.")
            except Exception:
                pass
        return (False, out or "Failed to send registrations summary.")

    def get_registered_users(self) -> Optional[List[Dict[str, Any]]]:
        """Fetches all registered users from the website database."""
        import json
        ok, out = self._call_sentinel("/registered-users", method="GET", timeout=8)
        if ok and out:
            try:
                data = json.loads(out)
                return data.get("users", [])
            except Exception as e:
                print(f"Error parsing registered users JSON: {e}")
        return None



