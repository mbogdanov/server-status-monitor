"""
Background monitoring engine for Rampart (Server Status Monitor).
Executes ICMP ping, TCP port probes, and HTTP/HTTPS health checks concurrently.
Tracks uptime metrics and triggers notifications upon outage or recovery.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import os
import re
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import requests

from config import ConfigManager
from notifier import Notifier


class MonitorResult:

    def __init__(
        self,
        monitor_id: str,
        name: str,
        monitor_type: str,
        target: str,
        is_up: bool,
        latency_ms: int = 0,
        status_code: Optional[int] = None,
        message: str = "",
        timestamp: Optional[datetime] = None,
    ):
        self.monitor_id = monitor_id
        self.name = name
        self.monitor_type = monitor_type
        self.target = target
        self.is_up = is_up
        self.latency_ms = latency_ms
        self.status_code = status_code
        self.message = message
        self.timestamp = timestamp or datetime.now()

    def formatted_time(self) -> str:
        return self.timestamp.strftime("%H:%M:%S")


class MonitorEngine:

    def __init__(self, config_manager: ConfigManager, notifier: Notifier):
        self.config_manager = config_manager
        self.notifier = notifier

        # State tracking per monitor_id:
        # {
        #    monitor_id: {
        #       "consecutive_failures": int,
        #       "is_currently_down": bool,
        #       "total_checks": int,
        #       "successful_checks": int,
        #       "last_result": MonitorResult
        #    }
        # }
        self.monitor_states: Dict[str, Dict[str, Any]] = {}
        self.overall_status: str = "unknown"  # "healthy", "degraded", "down", "rebooting"
        self.last_check_time: Optional[datetime] = None
        self.next_check_countdown: int = 0

        # Reboot sequence tracking
        self.is_rebooting: bool = False
        self.reboot_start_time: Optional[float] = None
        self.reboot_timeout_seconds: int = 150

        self.on_results_updated: List[Callable[[Dict[str, Any]], None]] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._trigger_event = threading.Event()
        self._is_checking = False

    def add_update_listener(self, callback: Callable[[Dict[str, Any]], None]):
        self.on_results_updated.append(callback)

    def start_reboot_sequence(self):
        """Puts engine into reboot mode: fast polling and suppressed outage alarms."""
        self.is_rebooting = True
        self.reboot_start_time = time.time()
        self.overall_status = "rebooting"
        self.trigger_check_now()

    def cancel_reboot_sequence(self):
        self.is_rebooting = False
        self.reboot_start_time = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="MonitorLoopThread"
        )
        self._thread.start()

    def stop(self):
        self._running = False
        self._trigger_event.set()

    def trigger_check_now(self):
        """Signals the background loop to run checks immediately."""
        self._trigger_event.set()

    def _monitor_loop(self):
        # Initial check immediately upon start
        self._run_all_checks()

        while self._running:
            if self.is_rebooting:
                interval = 3  # Fast 3-second polling during reboot
            else:
                interval = int(self.config_manager.get("check_interval", 30))
            self.next_check_countdown = interval

            # Countdown loop in 1-second ticks so UI can display smooth countdown
            while self.next_check_countdown > 0 and self._running:
                # Wait up to 1 second for manual trigger event
                triggered = self._trigger_event.wait(timeout=1.0)
                if not self._running:
                    return
                if triggered:
                    self._trigger_event.clear()
                    break  # Break out to run check immediately
                self.next_check_countdown -= 1

            if self._running:
                self._run_all_checks()

    def _check_ping(self, target: str, timeout_sec: int) -> MonitorResult:
        t0 = time.time()
        timeout_ms = int(timeout_sec * 1000)
        try:
            # Windows ping: -n 1 (1 packet), -w timeout_ms
            cmd = ["ping", "-n", "1", "-w", str(timeout_ms), target]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                creationflags=getattr(
                    subprocess, "CREATE_NO_WINDOW", 0x08000000
                ),
            )
            elapsed_ms = round((time.time() - t0) * 1000)

            if proc.returncode == 0:
                # Parse latency from output e.g. "time=56ms" or "time<1ms"
                match = re.search(r"time[<=](\d+)ms", proc.stdout)
                latency = int(match.group(1)) if match else elapsed_ms
                return MonitorResult(
                    monitor_id="",
                    name="",
                    monitor_type="ping",
                    target=target,
                    is_up=True,
                    latency_ms=latency,
                    message=f"Reply in {latency}ms",
                )
            else:
                return MonitorResult(
                    monitor_id="",
                    name="",
                    monitor_type="ping",
                    target=target,
                    is_up=False,
                    latency_ms=0,
                    message="Host unreachable or timed out",
                )
        except Exception as e:
            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="ping",
                target=target,
                is_up=False,
                latency_ms=0,
                message=str(e),
            )

    def _check_tcp(
        self, host: str, port: int, timeout_sec: int
    ) -> MonitorResult:
        t0 = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(float(timeout_sec))
        try:
            res = s.connect_ex((host, port))
            elapsed_ms = round((time.time() - t0) * 1000)
            s.close()
            if res == 0:
                return MonitorResult(
                    monitor_id="",
                    name="",
                    monitor_type="tcp",
                    target=f"{host}:{port}",
                    is_up=True,
                    latency_ms=elapsed_ms,
                    message=f"Port {port} Open ({elapsed_ms}ms)",
                )
            else:
                return MonitorResult(
                    monitor_id="",
                    name="",
                    monitor_type="tcp",
                    target=f"{host}:{port}",
                    is_up=False,
                    latency_ms=0,
                    message=f"Port {port} Connection Refused (code {res})",
                )
        except Exception as e:
            s.close()
            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="tcp",
                target=f"{host}:{port}",
                is_up=False,
                latency_ms=0,
                message=f"Connection Error: {e}",
            )

    def _check_http(
        self, url: str, expected_status: int, timeout_sec: int
    ) -> MonitorResult:
        t0 = time.time()
        headers = {
            "User-Agent": "ServerStatusMonitor/1.0 (Windows NT; Linux VPS Sentinel)"
        }
        try:
            resp = requests.get(
                url,
                headers=headers,
                timeout=float(timeout_sec),
                allow_redirects=True,
                verify=True,
            )
            elapsed_ms = round((time.time() - t0) * 1000)

            # Respect explicit expected_status when configured; otherwise accept 2xx/3xx
            if expected_status and int(expected_status) > 0:
                is_healthy = resp.status_code == int(expected_status)
            else:
                is_healthy = 200 <= resp.status_code < 400

            status_desc = f"{resp.status_code} {resp.reason}"
            msg = (
                f"{status_desc} ({elapsed_ms}ms)"
                if is_healthy
                else f"Unexpected Status {resp.status_code}"
            )

            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="http",
                target=url,
                is_up=is_healthy,
                latency_ms=elapsed_ms,
                status_code=resp.status_code,
                message=msg,
            )
        except requests.exceptions.Timeout:
            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="http",
                target=url,
                is_up=False,
                latency_ms=0,
                status_code=None,
                message="HTTP Request Timed Out",
            )
        except requests.exceptions.SSLError as ssl_err:
            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="http",
                target=url,
                is_up=False,
                latency_ms=0,
                status_code=None,
                message=f"SSL Certificate Error: {ssl_err}",
            )
        except requests.exceptions.ConnectionError:
            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="http",
                target=url,
                is_up=False,
                latency_ms=0,
                status_code=None,
                message="Connection Refused / Failed",
            )
        except Exception as e:
            return MonitorResult(
                monitor_id="",
                name="",
                monitor_type="http",
                target=url,
                is_up=False,
                latency_ms=0,
                status_code=None,
                message=str(e),
            )

    def _execute_single_check(
        self, mon: Dict[str, Any], timeout_sec: int
    ) -> MonitorResult:
        m_id = mon.get("id", "")
        name = mon.get("name", "Unnamed")
        m_type = mon.get("type", "http").lower()
        target = mon.get("target", "")

        if m_type == "ping":
            res = self._check_ping(target, timeout_sec)
        elif m_type == "tcp":
            port = int(mon.get("port", 80))
            res = self._check_tcp(target, port, timeout_sec)
        else:  # http or https
            expected = int(mon.get("expected_status", 200))
            res = self._check_http(target, expected, timeout_sec)

        res.monitor_id = m_id
        res.name = name
        res.monitor_type = m_type
        return res

    def _run_all_checks(self):
        if self._is_checking:
            return
        self._is_checking = True
        try:
            monitors = [
                m
                for m in self.config_manager.get_monitors()
                if m.get("enabled", True)
            ]
            timeout_sec = int(self.config_manager.get("timeout_seconds", 6))
            threshold = int(self.config_manager.get("failure_threshold", 2))

            results: List[MonitorResult] = []

            # Run concurrently across up to 8 threads
            with ThreadPoolExecutor(
                max_workers=min(len(monitors) or 1, 8)
            ) as executor:
                futures = {
                    executor.submit(
                        self._execute_single_check, mon, timeout_sec
                    ): mon
                    for mon in monitors
                }
                for future in as_completed(futures):
                    try:
                        res = future.result()
                        results.append(res)
                    except Exception as e:
                        mon = futures[future]
                        results.append(
                            MonitorResult(
                                monitor_id=mon.get("id", ""),
                                name=mon.get("name", ""),
                                monitor_type=mon.get("type", ""),
                                target=mon.get("target", ""),
                                is_up=False,
                                latency_ms=0,
                                message=f"Internal probe error: {e}",
                            )
                        )

            # Preserve monitor configuration order in results list
            order_map = {
                mon.get("id"): idx for idx, mon in enumerate(monitors)
            }
            results.sort(key=lambda r: order_map.get(r.monitor_id, 999))

            # Process state transitions and trigger alerts
            down_count = 0
            ping_or_ssh_down = False
            ping_up = False
            ssh_up = False

            for res in results:
                m_id = res.monitor_id
                if m_id not in self.monitor_states:
                    self.monitor_states[m_id] = {
                        "consecutive_failures": 0,
                        "is_currently_down": False,
                        "total_checks": 0,
                        "successful_checks": 0,
                        "last_result": None,
                    }

                st = self.monitor_states[m_id]
                st["total_checks"] += 1
                st["last_result"] = res

                if res.is_up:
                    if res.monitor_type == "ping":
                        ping_up = True
                    elif res.monitor_type == "tcp" and "22" in res.target:
                        ssh_up = True

                    st["successful_checks"] += 1
                    # Was it down before? Check recovery
                    if st["is_currently_down"] and not self.is_rebooting:
                        st["is_currently_down"] = False
                        st["consecutive_failures"] = 0
                        self.notifier.alert_recovered(res.name, res.latency_ms)
                    else:
                        st["is_currently_down"] = False
                        st["consecutive_failures"] = 0
                else:
                    down_count += 1
                    if res.monitor_type in ("ping", "tcp"):
                        ping_or_ssh_down = True
                    st["consecutive_failures"] += 1

                    # Trigger alert only when reaching threshold, and ONLY if not in user-requested reboot
                    if (
                        st["consecutive_failures"] >= threshold
                        and not st["is_currently_down"]
                        and not self.is_rebooting
                    ):
                        st["is_currently_down"] = True
                        self.notifier.alert_down(res.name, res.message)

            # Check reboot lifecycle if in reboot sequence
            if self.is_rebooting:
                now_t = time.time()
                elapsed = round(now_t - (self.reboot_start_time or now_t))

                # Check if server has recovered (ping & SSH are up, or all services up)
                if (ping_up and ssh_up) or (down_count == 0 and len(results) > 0):
                    self.is_rebooting = False
                    self.overall_status = "healthy" if down_count == 0 else "degraded"
                    self.notifier.log_incident(
                        "RECOVERY",
                        "Server Reboot",
                        f"Reboot finished! Server is back online in {elapsed}s.",
                    )
                    self.notifier.play_sound("recovery")
                    self.notifier.show_toast(
                        "🟢 Server Reboot Complete",
                        f"Linux VPS restarted and is fully reachable ({elapsed}s)!",
                    )
                elif elapsed > self.reboot_timeout_seconds:
                    # Timed out waiting for reboot
                    self.is_rebooting = False
                    self.overall_status = "down"
                    self.notifier.alert_down(
                        "Server Reboot",
                        f"Reboot timed out after {elapsed}s! Server has not returned online.",
                    )
                else:
                    self.overall_status = "rebooting"
            else:
                # Normal overall status calculation
                if len(results) == 0:
                    self.overall_status = "unknown"
                elif down_count == 0:
                    self.overall_status = "healthy"
                elif down_count == len(results) or ping_or_ssh_down:
                    self.overall_status = "down"
                else:
                    self.overall_status = "degraded"

            self.last_check_time = datetime.now()

            # Compile update payload
            payload = {
                "overall_status": self.overall_status,
                "down_count": down_count,
                "total_monitors": len(results),
                "last_check_time": self.last_check_time,
                "results": results,
                "states": self.monitor_states,
            }

            # Notify listeners
            for listener in self.on_results_updated:
                try:
                    listener(payload)
                except Exception as e:
                    print(f"Error in monitor engine listener: {e}")

        except Exception as e:
            print(f"Error in monitor run cycle: {e}")
        finally:
            self._is_checking = False
