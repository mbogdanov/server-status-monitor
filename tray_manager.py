"""
System Tray Manager for Rampart (Server Status Monitor).
Maintains a dynamic notification area icon reflecting real-time server health.
Provides quick actions for SSH, manual refresh, and dashboard toggle.
"""

import os
import subprocess
import threading
from typing import Callable, Optional
from PIL import Image
import pystray


class TrayManager:

    def __init__(self, config_manager, app_callbacks: dict):
        self.config_manager = config_manager
        self.app_callbacks = app_callbacks
        self.icon: Optional[pystray.Icon] = None
        self._current_status = "healthy"

        # Load icons
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.icons = {
            "green": Image.open(os.path.join(base_dir, "icon_green.png")),
            "yellow": Image.open(os.path.join(base_dir, "icon_yellow.png")),
            "red": Image.open(os.path.join(base_dir, "icon_red.png")),
            "default": Image.open(os.path.join(base_dir, "app_icon.png")),
        }

    def start(self):
        """Starts pystray icon in a background thread."""
        initial_img = self.icons["green"]
        menu = self._build_menu()

        self.icon = pystray.Icon(
            name="ServerStatusMonitor",
            icon=initial_img,
            title="Rampart: Checking...",
            menu=menu,
        )

        threading.Thread(
            target=self.icon.run, daemon=True, name="SystemTrayThread"
        ).start()

    def stop(self):
        if self.icon:
            self.icon.stop()

    def get_icon(self) -> Optional[pystray.Icon]:
        return self.icon

    def _build_menu(self):
        def _toggle_mute(icon, item):
            current = self.config_manager.get("sound_alerts", True)
            self.config_manager.set("sound_alerts", not current)

        def _is_muted(item):
            return not self.config_manager.get("sound_alerts", True)

        def _toggle_autostart(icon, item):
            current = self.config_manager.get("start_with_windows", False)
            new_val = not current
            self.config_manager.set("start_with_windows", new_val)
            if "toggle_autostart" in self.app_callbacks:
                self.app_callbacks["toggle_autostart"](new_val)

        def _is_autostart(item):
            return self.config_manager.get("start_with_windows", False)

        return pystray.Menu(
            pystray.MenuItem(
                "Open Dashboard",
                lambda: self.app_callbacks.get("show_window", lambda: None)(),
                default=True,
            ),
            pystray.MenuItem(
                "🛡️ Threat Intel (Elastic)",
                lambda: self.app_callbacks.get("show_threats", lambda: None)(),
            ),
            pystray.MenuItem(
                "🔄 Check Now",
                lambda: self.app_callbacks.get("check_now", lambda: None)(),
            ),
            pystray.MenuItem(
                "⚡ Quick SSH (ssh vps)", lambda: self._launch_ssh()
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "🛠️ Server Actions",
                pystray.Menu(
                    pystray.MenuItem(
                        "🔄 Reboot Server (Full OS)...",
                        lambda: self.app_callbacks.get("request_reboot", lambda: None)(),
                    ),
                    pystray.MenuItem(
                        "⚡ Restart Web Stack (Caddy + PHP)",
                        lambda: self.app_callbacks.get("restart_web", lambda: None)(),
                    ),
                    pystray.MenuItem(
                        "🗄️ Restart MariaDB Database",
                        lambda: self.app_callbacks.get("restart_db", lambda: None)(),
                    ),
                ),
            ),
            pystray.MenuItem(
                "📋 Incident Log",
                lambda: self.app_callbacks.get("show_logs", lambda: None)(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Mute Sound Alerts", _toggle_mute, checked=_is_muted
            ),
            pystray.MenuItem(
                "Start with Windows", _toggle_autostart, checked=_is_autostart
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Exit Monitor",
                lambda: self.app_callbacks.get("exit_app", lambda: None)(),
            ),
        )

    def _launch_ssh(self):
        """Launches a Windows Terminal or PowerShell SSH session."""
        try:
            # Try launching Windows Terminal first, fallback to powershell
            cmd = ["wt.exe", "powershell", "-NoExit", "-Command", "ssh vps"]
            try:
                subprocess.Popen(cmd)
            except FileNotFoundError:
                subprocess.Popen(
                    [
                        "powershell.exe",
                        "-NoExit",
                        "-Command",
                        "Write-Host 'Connecting to Linux VPS (vps)...' -ForegroundColor Cyan; ssh vps",
                    ]
                )
        except Exception as e:
            print(f"Failed to launch SSH: {e}")

    def update_status(self, status: str, down_count: int, total_count: int):
        """Updates the tray icon color and tooltip based on live status."""
        self._current_status = status
        if not self.icon:
            return

        server_name = self.config_manager.get("server_name", "Linux VPS")

        if status == "rebooting":
            self.icon.icon = self.icons["yellow"]
            self.icon.title = (
                f"{server_name}: 🔄 REBOOT IN PROGRESS (Awaiting recovery...)"
            )
        elif status == "healthy":
            self.icon.icon = self.icons["green"]
            self.icon.title = (
                f"{server_name}: All OK ({total_count}/{total_count})"
            )
        elif status == "degraded":
            self.icon.icon = self.icons["yellow"]
            self.icon.title = f"{server_name}: {down_count} OF {total_count} SERVICES DOWN"
        else:  # down
            self.icon.icon = self.icons["red"]
            self.icon.title = (
                f"{server_name}: SERVER DOWN! ({down_count} services failed)"
            )
