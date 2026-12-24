"""
Notification and alerting system for Server Status Monitor.
Supports Windows system tray toasts, audio alerts via winsound, and incident logging.
"""

from datetime import datetime
import os
import subprocess
import threading
from typing import Callable, List, Optional
import winsound

INCIDENTS_LOG_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "incidents.log"
)

_PS_TOAST_SCRIPT = (
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
    "$tmpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
    "$xml = [xml]$tmpl.GetXml(); "
    "$t = $xml.GetElementsByTagName('text'); "
    "$t[0].AppendChild($xml.CreateTextNode($env:SSM_TOAST_TITLE)) | Out-Null; "
    "$t[1].AppendChild($xml.CreateTextNode($env:SSM_TOAST_MSG)) | Out-Null; "
    "$notif = [Windows.UI.Notifications.ToastNotification]::new($xml); "
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Server Status Monitor').Show($notif);"
)


class Incident:

    def __init__(
        self,
        level: str,
        title: str,
        message: str,
        timestamp: Optional[datetime] = None,
    ):
        self.level = level  # "ALERT", "RECOVERY", "INFO", "WARNING"
        self.title = title
        self.message = message
        self.timestamp = timestamp or datetime.now()

    def formatted_time(self) -> str:
        return self.timestamp.strftime("%Y-%m-%d %H:%M:%S")

    def __str__(self) -> str:
        return f"[{self.formatted_time()}] [{self.level}] {self.title}: {self.message}"


class Notifier:

    def __init__(self, config_manager, tray_getter: Optional[Callable] = None):
        self.config_manager = config_manager
        self.tray_getter = tray_getter
        self.incidents: List[Incident] = []
        self.listeners: List[Callable[[Incident], None]] = []
        self._load_recent_incidents()

    def add_listener(self, callback: Callable[[Incident], None]):
        self.listeners.append(callback)

    def _load_recent_incidents(self):
        """Loads last 50 lines from incidents.log if it exists."""
        if not os.path.exists(INCIDENTS_LOG_FILE):
            return
        try:
            with open(INCIDENTS_LOG_FILE, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for line in lines[-50:]:
                    line = line.strip()
                    if not line:
                        continue
                    # Parse simple format: [2026-09-27 13:00:00] [LEVEL] Title: Message
                    parts = line.split("] [")
                    if len(parts) >= 2:
                        time_part = parts[0].strip("[] ")
                        rest = parts[1]
                        lvl_msg = rest.split("] ", 1)
                        level = lvl_msg[0] if len(lvl_msg) > 0 else "INFO"
                        body = lvl_msg[1] if len(lvl_msg) > 1 else ""
                        title_msg = body.split(": ", 1)
                        title = title_msg[0] if len(title_msg) > 0 else ""
                        msg = title_msg[1] if len(title_msg) > 1 else ""
                        try:
                            dt = datetime.strptime(
                                time_part, "%Y-%m-%d %H:%M:%S"
                            )
                        except Exception:
                            dt = datetime.now()
                        self.incidents.append(Incident(level, title, msg, dt))
        except Exception as e:
            print(f"Error loading incidents: {e}")

    def log_incident(self, level: str, title: str, message: str) -> Incident:
        incident = Incident(level, title, message)
        self.incidents.append(incident)
        if len(self.incidents) > 300:
            self.incidents = self.incidents[-300:]

        # Append to log file
        try:
            with open(INCIDENTS_LOG_FILE, "a", encoding="utf-8") as f:
                f.write(str(incident) + "\n")
        except Exception as e:
            print(f"Failed to write to incident log: {e}")

        # Notify UI listeners
        for listener in self.listeners:
            try:
                listener(incident)
            except Exception as e:
                print(f"Error notifying incident listener: {e}")

        return incident

    def play_sound(self, sound_type: str):
        """Plays sound in a daemon thread so it doesn't block."""
        if not self.config_manager.get("sound_alerts", True):
            return

        def _play():
            try:
                if sound_type == "alert":
                    # Distinct warning double-beep
                    winsound.Beep(950, 180)
                    winsound.Beep(650, 320)
                elif sound_type == "recovery":
                    # Cheerful uplifting chord
                    winsound.Beep(523, 110)  # C5
                    winsound.Beep(659, 110)  # E5
                    winsound.Beep(784, 220)  # G5
                elif sound_type == "test":
                    winsound.Beep(700, 150)
                    winsound.Beep(880, 200)
            except Exception as e:
                print(f"Winsound error: {e}")

        threading.Thread(target=_play, daemon=True).start()

    def show_toast(self, title: str, message: str):
        """Sends a desktop notification."""
        if not self.config_manager.get("toast_notifications", True):
            return

        tray_icon = self.tray_getter() if self.tray_getter else None
        if tray_icon and hasattr(tray_icon, "notify"):
            try:
                tray_icon.notify(message, title)
                return
            except Exception as e:
                print(f"Tray notification failed: {e}")

        # Fallback to Windows PowerShell toast if tray notify wasn't available
        def _ps_toast():
            try:
                safe_title = (
                    "" if title is None else str(title)
                ).replace("\x00", "")
                safe_msg = (
                    "" if message is None else str(message)
                ).replace("\x00", "")
                env = os.environ.copy()
                env["SSM_TOAST_TITLE"] = safe_title
                env["SSM_TOAST_MSG"] = safe_msg

                subprocess.run(
                    ["powershell", "-NoProfile", "-Command", _PS_TOAST_SCRIPT],
                    env=env,
                    creationflags=getattr(
                        subprocess, "CREATE_NO_WINDOW", 0x08000000
                    ),
                )
            except Exception as e:
                print(f"Fallback toast failed: {e}")

        threading.Thread(target=_ps_toast, daemon=True).start()

    def alert_down(self, service_name: str, reason: str):
        """Triggers outage alert (toast + sound + log)."""
        title = f"🔴 ALERT: {service_name} is DOWN!"
        self.log_incident("ALERT", service_name, f"DOWN: {reason}")
        self.play_sound("alert")
        self.show_toast(title, f"{reason}. Check dashboard for details.")

    def alert_recovered(self, service_name: str, latency_ms: int):
        """Triggers recovery alert."""
        title = f"🟢 RECOVERED: {service_name} is Back Online"
        msg = f"Service responded normally ({latency_ms}ms)."
        self.log_incident("RECOVERY", service_name, msg)
        self.play_sound("recovery")
        self.show_toast(title, msg)

    def test_alert(self):
        """Sends a test toast and sound."""
        self.play_sound("test")
        self.show_toast(
            "🔔 Test Notification",
            "Server Status Monitor alerts are functioning properly!",
        )
        self.log_incident(
            "INFO", "System", "Triggered manual notification test."
        )
