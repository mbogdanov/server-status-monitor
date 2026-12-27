"""
Linux VPS Server Status & Control Center - Native Desktop App (Option 1)
Powered by pywebview (Edge WebView2) and connected to https://monitor.example.com (Option 2).
"""

import ctypes
import json
import os
import socket
import subprocess
import sys
import time
import threading
import urllib.parse
import webbrowser
from typing import Optional, Tuple

try:
    import winreg
except ImportError:
    winreg = None

import requests
from PIL import Image
import webview

try:
    import pystray
    from pystray import MenuItem as item
except ImportError:
    pystray = None

DIR = os.path.dirname(os.path.abspath(__file__))


def _load_dotenv(path: str) -> None:
    """Loads KEY=VALUE lines from a local .env file without overriding real environment variables."""
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                if key:
                    os.environ.setdefault(key, value)
    except OSError:
        pass


_load_dotenv(os.path.join(DIR, ".env"))

API_KEY = os.environ.get("MONITOR_API_KEY", "")
API_KEY_HEADER = os.environ.get("MONITOR_API_KEY_HEADER", "X-Monitor-Api-Key")
MONITOR_BASE_URL = os.environ.get("MONITOR_BASE_URL", "https://monitor.example.com").rstrip("/")
# Never pass API keys in URL query strings (keeps secrets out of logs & browser history)
URL = MONITOR_BASE_URL
API_HEALTH = f"{MONITOR_BASE_URL}/api/endpoints-health"
API_HEADERS = {API_KEY_HEADER: API_KEY} if API_KEY else {}
VPS_HOST = os.environ.get("VPS_HOST", "").strip()

ICON_GREEN = os.path.join(DIR, "icon_green.png")
ICON_YELLOW = os.path.join(DIR, "icon_yellow.png")
ICON_RED = os.path.join(DIR, "icon_red.png")
ICON_DEFAULT = os.path.join(DIR, "app_icon.png")

REG_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
REG_APP_NAME = "ServerStatusMonitor"


def _default_host_label() -> str:
    """Returns the best available host label from environment without hardcoded IPs."""
    if VPS_HOST:
        return VPS_HOST
    parsed = urllib.parse.urlparse(MONITOR_BASE_URL)
    return parsed.hostname or "Monitor Host"


def get_primary_work_area() -> Tuple[int, int]:
    """Returns (width, height) of the primary monitor work area excluding the taskbar."""
    if sys.platform == "win32":
        try:
            class _RECT(ctypes.Structure):
                _fields_ = [
                    ("left", ctypes.c_long),
                    ("top", ctypes.c_long),
                    ("right", ctypes.c_long),
                    ("bottom", ctypes.c_long),
                ]

            rect = _RECT()
            spi_getworkarea = 0x0030
            if ctypes.windll.user32.SystemParametersInfoW(spi_getworkarea, 0, ctypes.byref(rect), 0):
                w = int(rect.right - rect.left)
                h = int(rect.bottom - rect.top)
                if w > 0 and h > 0:
                    return w, h
        except Exception:
            pass

    try:
        screens = getattr(webview, "screens", None)
        if screens:
            primary = screens[0]
            w = int(getattr(primary, "width", 0))
            h = int(getattr(primary, "height", 0))
            if w > 0 and h > 0:
                return w, max(480, h - 48)
    except Exception:
        pass

    return 1366, 728


def compute_window_geometry(
    work_area: Optional[Tuple[int, int]] = None,
    preferred_width: int = 1280,
    preferred_height: int = 820,
    max_ratio: float = 0.85,
) -> Tuple[int, int, Tuple[int, int]]:
    """Computes (width, height, (min_width, min_height)) clamped to max_ratio of the work area."""
    work_w, work_h = work_area if work_area is not None else get_primary_work_area()
    max_w = max(320, int(work_w * max_ratio))
    max_h = max(240, int(work_h * max_ratio))

    width = min(preferred_width, max_w)
    height = min(preferred_height, max_h)

    min_width = min(800, width)
    min_height = min(520, height)
    return width, height, (min_width, min_height)


def toggle_windows_autostart(enable: bool):
    """Adds or removes the canonical desktop_app.py monitor from Windows Startup registry."""
    if winreg is None:
        print("Windows registry is unavailable on this platform.")
        return
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            REG_RUN_KEY,
            0,
            winreg.KEY_SET_VALUE | winreg.KEY_READ,
        )
        if enable:
            pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            if not os.path.exists(pythonw):
                pythonw = sys.executable
            app_script = os.path.abspath(__file__)
            cmd = f'"{pythonw}" "{app_script}" --minimized'
            winreg.SetValueEx(key, REG_APP_NAME, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(key, REG_APP_NAME)
            except FileNotFoundError:
                pass
        winreg.CloseKey(key)
    except Exception as e:
        print(f"Error updating registry autostart: {e}")


VNC_HOST = os.environ.get("VNC_HOST", "").strip()
VNC_PASS = os.environ.get("VNC_PASS", "")
VNC_EXE = os.environ.get("VNC_EXE", r"C:\Program Files\TigerVNC\vncviewer.exe")


def generate_vnc_passwd(password: str) -> bytes:
    """Generates standard VNC 8-byte obfuscated DES password file."""
    def bit_reverse(b):
        r = 0
        for i in range(8):
            r = (r << 1) | ((b >> i) & 1)
        return r

    PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
           10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
           63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
           14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]

    PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
           23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
           41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
           44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]

    SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

    IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
          62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
          57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
          61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]

    FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
          38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
          36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
          34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]

    E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
         8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
         16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
         24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]

    P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
         2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]

    S = [
        [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
         [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
         [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
         [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
        [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
         [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
         [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
         [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
        [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
         [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
         [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
         [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
        [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
         [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
         [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
         [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
        [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
         [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
         [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
         [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
        [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
         [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
         [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
         [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
        [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
         [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
         [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
         [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
        [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
         [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
         [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
         [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]
    ]

    def permute(bits, table):
        return [bits[i - 1] for i in table]

    def bytes_to_bits(data):
        bits = []
        for b in data:
            for i in range(7, -1, -1):
                bits.append((b >> i) & 1)
        return bits

    def bits_to_bytes(bits):
        res = bytearray()
        for i in range(0, len(bits), 8):
            b = 0
            for j in range(8):
                b = (b << 1) | bits[i + j]
            res.append(b)
        return bytes(res)

    def key_schedule(key_bytes):
        key_bits = bytes_to_bits(key_bytes)
        key56 = permute(key_bits, PC1)
        c, d = key56[:28], key56[28:]
        subkeys = []
        for shift in SHIFTS:
            c = c[shift:] + c[:shift]
            d = d[shift:] + d[:shift]
            subkeys.append(permute(c + d, PC2))
        return subkeys

    def des_block_encrypt(block_bytes, subkeys):
        bits = permute(bytes_to_bits(block_bytes), IP)
        l, r = bits[:32], bits[32:]
        for k in subkeys:
            er = permute(r, E)
            x = [er[i] ^ k[i] for i in range(48)]
            s_out = []
            for i in range(8):
                chunk = x[i*6:(i+1)*6]
                row = (chunk[0] << 1) | chunk[5]
                col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
                val = S[i][row][col]
                s_out.extend([(val >> (3 - j)) & 1 for j in range(4)])
            p_out = permute(s_out, P)
            new_r = [l[i] ^ p_out[i] for i in range(32)]
            l, r = r, new_r
        return bits_to_bytes(permute(r + l, FP))

    pwd_bytes = password.encode('latin1')[:8].ljust(8, b'\x00')
    fixed_key = bytes([23, 82, 107, 6, 35, 78, 88, 7])
    fixed_key_rev = bytes([bit_reverse(b) for b in fixed_key])
    subkeys = key_schedule(fixed_key_rev)
    return des_block_encrypt(pwd_bytes, subkeys)


def set_windows_clipboard(text: str):
    """Sets text on the Windows clipboard."""
    try:
        import win32clipboard
        win32clipboard.OpenClipboard()
        win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardText(text, win32clipboard.CF_UNICODETEXT)
        win32clipboard.CloseClipboard()
        return True
    except Exception:
        pass
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", f"Set-Clipboard -Value '{text}'"],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            timeout=2
        )
        return True
    except Exception:
        return False


class DesktopBridge:
    """JS Bridge exposed to web_index.html under window.pywebview.api"""
    def __init__(self, app):
        self._app = app

    def open_terminal(self):
        """Launches native SSH session via Windows Terminal or PowerShell."""
        try:
            subprocess.Popen(["wt.exe", "-p", "PowerShell", "ssh", "vps"])
            return {"status": "ok", "app": "Windows Terminal"}
        except Exception:
            try:
                subprocess.Popen(["powershell.exe", "-NoExit", "-Command", "ssh vps"])
                return {"status": "ok", "app": "PowerShell"}
            except Exception as e:
                return {"status": "error", "message": str(e)}

    def open_vnc(self):
        """Launches TigerVNC connected to VPS out-of-band rescue console with auto-login."""
        return self._app.launch_vnc()

    def open_browser(self):
        """Opens the remote web dashboard in the system default web browser."""
        webbrowser.open(URL)
        return True

    def notify(self, title: str, message: str):
        """Displays a desktop notification via pystray or PowerShell toast."""
        if self._app and self._app.tray_icon:
            self._app.tray_icon.notify(message, title)
        return True

    def hide_window(self):
        """Hides the desktop window to system tray."""
        if self._app and self._app.window:
            self._app.window.hide()
        return True

    def get_desktop_info(self):
        """Exposes desktop runtime metadata (tray status and configured hosts) to web_index.html."""
        return {
            "tray_active": bool(self._app and self._app.tray_icon is not None),
            "host": self._app.host_label if self._app else _default_host_label(),
            "vps_host": VPS_HOST,
            "vnc_host": VNC_HOST,
            "monitor_base_url": MONITOR_BASE_URL,
        }


class ServerMonitorApp:
    def __init__(self, start_minimized: bool = False):
        self.start_minimized = start_minimized
        self.window: Optional[webview.Window] = None
        self.tray_icon = None
        self.bridge: DesktopBridge = DesktopBridge(self)
        self._proxy_server = None
        self.is_exiting = False
        self.last_status = "unknown"
        self.down_monitors_history = set()
        self.down_monitor_streaks = {}
        self.first_minimize_warned = False
        self.server_was_down = False
        self.consecutive_failures = 0
        self.total_monitors = 0
        self.host_label = _default_host_label()

        # Load icon images for tray
        self.icons = {
            "green": Image.open(ICON_GREEN) if os.path.exists(ICON_GREEN) else None,
            "yellow": Image.open(ICON_YELLOW) if os.path.exists(ICON_YELLOW) else None,
            "red": Image.open(ICON_RED) if os.path.exists(ICON_RED) else None,
            "default": Image.open(ICON_DEFAULT) if os.path.exists(ICON_DEFAULT) else None,
        }

    def launch_vnc(self):
        """Launches TigerVNC to VPS out-of-band rescue console."""
        pwd_file = os.path.join(DIR, "vnc.pwd")
        if VNC_PASS:
            set_windows_clipboard(VNC_PASS)
            try:
                if not os.path.exists(pwd_file):
                    with open(pwd_file, "wb") as f:
                        f.write(generate_vnc_passwd(VNC_PASS))
            except Exception:
                pass

        args = [VNC_EXE]
        if os.path.exists(pwd_file):
            args.extend(["-PasswordFile", pwd_file])
        args.append(VNC_HOST)

        try:
            subprocess.Popen(args)
            if self.tray_icon:
                self.tray_icon.notify(
                    f"Connected to {VNC_HOST}.",
                    "TigerVNC Emergency Console",
                )
            return {"status": "ok", "host": VNC_HOST}
        except Exception as e:
            return {"status": "error", "message": str(e), "host": VNC_HOST}

    def start_tray(self):
        if not pystray:
            print("pystray not installed, running without system tray.")
            return

        def _on_show(icon, item):
            self.show_window()

        def _on_check(icon, item):
            if self.window:
                self.window.evaluate_js("triggerCheckNow();")

        def _on_reboot(icon, item):
            self.show_window()
            if self.window:
                self.window.evaluate_js("promptReboot();")

        def _on_browser(icon, item):
            webbrowser.open(URL)

        def _on_terminal(icon, item):
            try:
                subprocess.Popen(["wt.exe", "-p", "PowerShell", "ssh", "vps"])
            except Exception:
                subprocess.Popen(["powershell.exe", "-NoExit", "-Command", "ssh vps"])

        def _on_vnc(icon, item):
            self.launch_vnc()

        def _on_exit(icon, item):
            self.quit()

        menu = pystray.Menu(
            item("Show Dashboard", _on_show, default=True),
            item("Check Now", _on_check),
            item("Open SSH Terminal", _on_terminal),
            item("🖥️ Emergency VNC Console", _on_vnc),
            item("Open in Web Browser", _on_browser),
            item("Reboot Server...", _on_reboot),
            pystray.Menu.SEPARATOR,
            item("Exit Monitor", _on_exit),
        )

        icon_img = self.icons["green"] or self.icons["default"]
        self.tray_icon = pystray.Icon(
            "ServerStatusMonitor",
            icon_img,
            "Server Status Monitor: Initializing...",
            menu,
        )

        threading.Thread(target=self.tray_icon.run, daemon=True).start()

    def show_window(self):
        if self.window:
            self.window.show()
            self.window.restore()

    def hide_window(self):
        if self.window:
            self.window.hide()

    def _shutdown_proxy(self):
        """Shuts down the ephemeral local auth proxy if it is running."""
        proxy = getattr(self, "_proxy_server", None)
        if proxy is not None:
            self._proxy_server = None
            try:
                proxy.shutdown()
                proxy.server_close()
            except Exception:
                pass

    def on_closing(self):
        """Minimizes to tray only when a tray icon is active; exits cleanly otherwise."""
        if self.is_exiting:
            return True

        if self.tray_icon is not None:
            self.hide_window()
            if not self.first_minimize_warned:
                self.first_minimize_warned = True
                self.tray_icon.notify(
                    "Monitor continues running in the background. Right-click the tray icon to restore or exit.",
                    "Minimized to Tray",
                )
            return False  # Prevent window destruction

        self.is_exiting = True
        self._shutdown_proxy()
        return True

    def update_tray_status(self, status: str, down_count: int, total_count: int, avg_latency: int = 0):
        if not self.tray_icon:
            return

        if total_count <= 0:
            tooltip = (
                f"Linux VPS ({self.host_label}) ALERT: HOST UNREACHABLE!"
                if status == "red"
                else f"Linux VPS ({self.host_label}): Waiting for monitor data..."
            )
        elif down_count > 0:
            tooltip = f"Linux VPS ALERT: {down_count} OF {total_count} DOWN!"
        else:
            tooltip = f"Linux VPS: {total_count - down_count}/{total_count} Operational ({avg_latency}ms)"

        img = self.icons.get(status) or self.icons["default"]
        if img:
            self.tray_icon.icon = img
        self.tray_icon.title = tooltip

    def _probe_direct_protocols(self) -> dict:
        """
        Direct client-side multi-protocol probe from this computer to the VPS.
        Tests ICMP ping, SSH TCP port 22, and Web TCP port 443 independently.
        """
        results = {"ping": False, "ssh": False, "web": False, "vnc": False, "ping_ms": 0}
        target_host = VPS_HOST or urllib.parse.urlparse(MONITOR_BASE_URL).hostname or ""

        if target_host:
            # 1. ICMP Ping probe
            try:
                t0 = time.time()
                ping_cmd = ["ping", "-n", "1", "-w", "2000", target_host] if sys.platform == "win32" else ["ping", "-c", "1", "-W", "2", target_host]
                p = subprocess.run(
                    ping_cmd,
                    capture_output=True,
                    text=True,
                    timeout=3,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if p.returncode == 0:
                    results["ping"] = True
                    results["ping_ms"] = max(1, round((time.time() - t0) * 1000))
            except Exception:
                pass

            # 2. TCP Port 22 probe (SSH)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.5)
                s.connect((target_host, 22))
                s.close()
                results["ssh"] = True
            except Exception:
                results["ssh"] = False

            # 3. TCP Port 443 probe (HTTPS)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.5)
                s.connect((target_host, 443))
                s.close()
                results["web"] = True
            except Exception:
                results["web"] = False

        # 4. Out-of-band VNC probe (TigerVNC Port)
        if VNC_HOST and ":" in VNC_HOST:
            try:
                vnc_ip, vnc_port = VNC_HOST.rsplit(":", 1)
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.0)
                s.connect((vnc_ip, int(vnc_port)))
                s.close()
                results["vnc"] = True
            except Exception:
                results["vnc"] = False

        return results

    def _handle_server_failure(self, reason: str = ""):
        # Perform multi-protocol probe directly from client to VPS
        probes = self._probe_direct_protocols()
        # If the server is reachable over both SSH (22) and HTTPS (443), a transient HTTP timeout is not a host outage!
        if probes["ssh"] and probes["web"] and self.consecutive_failures < 3:
            return

        diag = []
        if probes["ping"]:
            diag.append(f"Ping: OK ({probes['ping_ms']}ms)")
        else:
            diag.append("Ping: TIMEOUT")

        if probes["ssh"]:
            diag.append("SSH (22): OPEN")
        else:
            diag.append("SSH (22): BLOCKED")

        if probes["web"]:
            diag.append("Web (443): OPEN")
        else:
            diag.append("Web (443): BLOCKED")

        if probes.get("vnc"):
            diag.append("VNC: READY")
        else:
            diag.append("VNC: DOWN")

        diag_str = " • ".join(diag)
        is_firewall_ban = probes["ping"] and not probes["ssh"] and not probes["web"]
        custom_reason = "Client IP Blocked by Server Firewall (Fail2ban/UFW)" if is_firewall_ban else f"Host Unreachable: {reason}"

        total = self.total_monitors
        self.update_tray_status("red", total, total, 0)
        if not self.server_was_down:
            self.server_was_down = True
            if self.tray_icon:
                notify_title = "FIREWALL BAN DETECTED" if is_firewall_ban else "SERVER OUTAGE DETECTED"
                notify_msg = (
                    f"VPS answers Ping, but SSH & Web are BLOCKED! ({diag_str})"
                    if is_firewall_ban
                    else f"Primary VPS ({self.host_label}) is DOWN! ({diag_str})"
                )
                self.tray_icon.notify(notify_msg, notify_title)

        # Synchronize outage state to the open GUI window immediately
        if self.window:
            try:
                js_err = json.dumps(f"{custom_reason} [{diag_str}]")
                self.window.evaluate_js(f"if (typeof handleServerOutage === 'function') handleServerOutage(new Error({js_err}));")
            except Exception:
                pass

    def background_health_loop(self):
        """Polls remote API to update tray state and fire desktop toasts on failure."""
        while not self.is_exiting:
            try:
                r = requests.get(API_HEALTH, headers=API_HEADERS, timeout=12)
                if r.status_code == 200:
                    self.consecutive_failures = 0
                    d = r.json()
                    monitors = d.get("monitors", [])
                    down_count = d.get("down_count", 0)
                    total = d.get("total_monitors", len(monitors))
                    avg_lat = d.get("avg_latency_ms", 0)
                    if total:
                        self.total_monitors = total
                    live_host = d.get("host") or d.get("hostname")
                    if live_host:
                        self.host_label = str(live_host)

                    status = "green"
                    if down_count > 0:
                        status = "red" if down_count >= 2 else "yellow"

                    self.update_tray_status(status, down_count, total, avg_lat)

                    # Handle recovery notification
                    if self.server_was_down:
                        self.server_was_down = False
                        if self.tray_icon:
                            self.tray_icon.notify(
                                f"Linux VPS ({self.host_label}) is back ONLINE! All services operational.",
                                "SERVER RECOVERED",
                            )
                        # Re-sync GUI window back to operational state
                        if self.window:
                            try:
                                self.window.evaluate_js("if (typeof fetchEndpointsHealth === 'function') { fetchEndpointsHealth(); fetchTelemetry(); }")
                            except Exception:
                                pass

                    # Check for newly degraded endpoints (require 2 consecutive down checks to suppress transient flaps)
                    raw_down = {m["name"] for m in monitors if not m.get("is_up", True)}
                    confirmed_down = set()
                    for m in monitors:
                        m_name = m["name"]
                        if m_name in raw_down:
                            self.down_monitor_streaks[m_name] = self.down_monitor_streaks.get(m_name, 0) + 1
                            if self.down_monitor_streaks[m_name] >= 2:
                                confirmed_down.add(m_name)
                        else:
                            self.down_monitor_streaks[m_name] = 0

                    newly_down = confirmed_down - self.down_monitors_history
                    if newly_down and self.tray_icon:
                        down_names = ", ".join(newly_down)
                        self.tray_icon.notify(
                            f"Warning: {down_names} is DOWN or unreachable!",
                            "VPS Server Status ALERT",
                        )
                    self.down_monitors_history = confirmed_down
                else:
                    self.consecutive_failures += 1
                    if self.consecutive_failures >= 3:
                        self._handle_server_failure(f"HTTP {r.status_code}")
            except Exception as e:
                self.consecutive_failures += 1
                if self.consecutive_failures >= 3:
                    self._handle_server_failure(str(e))

            time.sleep(15)

    def quit(self):
        """Cleans up tray, local auth proxy, and destroys window to quit."""
        self.is_exiting = True
        self._shutdown_proxy()
        if self.tray_icon:
            self.tray_icon.stop()
        if self.window:
            self.window.destroy()

    def _start_local_auth_proxy(self) -> str:
        """Starts an ephemeral loopback-only HTTP proxy (127.0.0.1:0) gated by a single-use
        bootstrap nonce and HttpOnly SameSite=Strict session cookie so only this WebView
        session can trigger authenticated upstream requests."""
        if not API_KEY:
            return URL
        import hmac
        import http.cookies
        import http.server
        import secrets
        import socketserver
        import urllib.parse

        upstream = MONITOR_BASE_URL
        boot_state = {"nonce": secrets.token_urlsafe(32)}
        session_secret = secrets.token_urlsafe(32)
        cookie_name = "_ssm_local"
        state_lock = threading.Lock()

        class _AuthProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _has_valid_session(self) -> bool:
                raw_cookie = self.headers.get("Cookie", "")
                if not raw_cookie:
                    return False
                jar = http.cookies.SimpleCookie()
                try:
                    jar.load(raw_cookie)
                except Exception:
                    return False
                morsel = jar.get(cookie_name)
                return bool(morsel) and hmac.compare_digest(morsel.value, session_secret)

            def _forward(self, method: str):
                if not self._has_valid_session():
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Forbidden: invalid local proxy session.")
                    return

                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length) if length > 0 else None
                fwd_headers = dict(API_HEADERS)
                for h in ("Content-Type", "Accept"):
                    if self.headers.get(h):
                        fwd_headers[h] = self.headers.get(h)
                # Strip internal local proxy cookie before forwarding upstream
                raw_cookie = self.headers.get("Cookie", "")
                if raw_cookie:
                    jar = http.cookies.SimpleCookie()
                    try:
                        jar.load(raw_cookie)
                        jar.pop(cookie_name, None)
                        cleaned = "; ".join(f"{k}={v.value}" for k, v in jar.items())
                        if cleaned:
                            fwd_headers["Cookie"] = cleaned
                    except Exception:
                        pass
                try:
                    resp = requests.request(
                        method,
                        f"{upstream}{self.path}",
                        headers=fwd_headers,
                        data=body,
                        timeout=20,
                        allow_redirects=False,
                    )
                    self.send_response(resp.status_code)
                    for k, v in resp.headers.items():
                        if k.lower() not in ("transfer-encoding", "connection", "content-encoding", "content-length"):
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(resp.content)))
                    self.end_headers()
                    self.wfile.write(resp.content)
                except Exception as e:
                    err_bytes = f"Proxy error: {e}".encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(err_bytes)))
                    self.end_headers()
                    self.wfile.write(err_bytes)

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/_boot":
                    tok = urllib.parse.parse_qs(parsed.query).get("t", [""])[0]
                    with state_lock:
                        expected = boot_state["nonce"]
                        valid = bool(expected) and hmac.compare_digest(tok, expected)
                        if valid:
                            boot_state["nonce"] = ""  # Single-use: invalidate immediately
                    if not valid:
                        self.send_response(403)
                        self.end_headers()
                        self.wfile.write(b"Forbidden: invalid or already used bootstrap token.")
                        return
                    self.send_response(302)
                    self.send_header("Set-Cookie", f"{cookie_name}={session_secret}; HttpOnly; SameSite=Strict; Path=/")
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                self._forward("GET")

            def do_POST(self):
                self._forward("POST")

            def do_DELETE(self):
                self._forward("DELETE")

        class _ThreadedProxy(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._proxy_server = _ThreadedProxy(("127.0.0.1", 0), _AuthProxyHandler)
        port = self._proxy_server.server_address[1]
        threading.Thread(target=self._proxy_server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{port}/_boot?t={boot_state['nonce']}"

    def run(self):
        self.start_tray()

        # Start background health poller for tray & toasts
        threading.Thread(target=self.background_health_loop, daemon=True).start()

        bridge = self.bridge
        launch_url = self._start_local_auth_proxy()
        width, height, min_size = compute_window_geometry()
        start_hidden = bool(self.start_minimized and self.tray_icon is not None)
        if self.start_minimized and not start_hidden:
            print("System tray unavailable; ignoring --minimized to avoid a hidden unreachable window.")

        # Create hardware-accelerated WebView2 window (authenticated via loopback header proxy)
        self.window = webview.create_window(
            title="Linux VPS Server Status & Control Center",
            url=launch_url,
            js_api=bridge,
            width=width,
            height=height,
            min_size=min_size,
            background_color="#0b1120",
            hidden=start_hidden,
        )

        self.window.events.closing += self.on_closing

        # Run pywebview with Edge Chromium backend
        webview.start(debug=False)


def main():
    try:
        start_min = "--minimized" in sys.argv or "-m" in sys.argv
        app = ServerMonitorApp(start_minimized=start_min)
        app.run()
    except Exception as e:
        import traceback
        with open(os.path.join(DIR, "app_error.log"), "w") as f:
            f.write(traceback.format_exc())





if __name__ == "__main__":
    main()
