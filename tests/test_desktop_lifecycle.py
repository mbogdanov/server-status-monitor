"""Unit tests for pywebview desktop lifecycle, screen-aware geometry, autostart ownership, and web_index.html invariants."""

import importlib
import os
import sys
import types
import unittest
import warnings
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _import_desktop_app_with_mocks(has_pystray: bool = True):
    """Imports desktop_app with lightweight mocks for GUI/OS-only dependencies."""
    fake_webview = types.ModuleType("webview")
    fake_webview.Window = object
    fake_webview.screens = []
    fake_webview.create_window = mock.MagicMock()
    fake_webview.start = mock.MagicMock()

    fake_pil = types.ModuleType("PIL")
    fake_pil_image = types.ModuleType("PIL.Image")
    fake_pil_image.open = mock.MagicMock(return_value=mock.MagicMock())
    fake_pil.Image = fake_pil_image

    fake_requests = types.ModuleType("requests")
    fake_requests.get = mock.MagicMock()
    fake_requests.request = mock.MagicMock()

    patched = {
        "webview": fake_webview,
        "PIL": fake_pil,
        "PIL.Image": fake_pil_image,
        "requests": fake_requests,
    }

    if has_pystray:
        fake_pystray = types.ModuleType("pystray")
        fake_pystray.MenuItem = mock.MagicMock()
        fake_pystray.Menu = mock.MagicMock()
        fake_pystray.Menu.SEPARATOR = "---"
        fake_pystray.Icon = mock.MagicMock()
        patched["pystray"] = fake_pystray
    else:
        patched["pystray"] = None

    sys.modules.pop("desktop_app", None)
    with mock.patch.dict(sys.modules, patched):
        import desktop_app
        return desktop_app, fake_webview


class TestDesktopLifecycle(unittest.TestCase):
    def test_compute_window_geometry_clamps_to_85_percent_work_area(self):
        desktop_app, _ = _import_desktop_app_with_mocks()

        # 1366x768 at 100% DPI (taskbar ~40px -> 1366x728 work area)
        w, h, (min_w, min_h) = desktop_app.compute_window_geometry(work_area=(1366, 728))
        self.assertLessEqual(w, int(1366 * 0.85))
        self.assertLessEqual(h, int(728 * 0.85))
        self.assertLessEqual(min_w, w)
        self.assertLessEqual(min_h, h)
        self.assertLessEqual(min_h, 520)

        # 1920x1080 at 150% DPI (~1280x680 logical work area)
        w150, h150, (min_w150, min_h150) = desktop_app.compute_window_geometry(work_area=(1280, 680))
        self.assertLessEqual(w150, int(1280 * 0.85))
        self.assertLessEqual(h150, int(680 * 0.85))
        self.assertLessEqual(min_w150, w150)
        self.assertLessEqual(min_h150, h150)

        # 1366x768 at 150% DPI (~910x485 logical work area)
        w_sm, h_sm, (min_w_sm, min_h_sm) = desktop_app.compute_window_geometry(work_area=(910, 485))
        self.assertLessEqual(w_sm, int(910 * 0.85))
        self.assertLessEqual(h_sm, int(485 * 0.85))
        self.assertLessEqual(min_w_sm, w_sm)
        self.assertLessEqual(min_h_sm, h_sm)

        # Large monitor (2560x1400 work area) caps at preferred size
        w_lg, h_lg, (min_w_lg, min_h_lg) = desktop_app.compute_window_geometry(work_area=(2560, 1400))
        self.assertEqual(w_lg, 1280)
        self.assertEqual(h_lg, 820)
        self.assertEqual((min_w_lg, min_h_lg), (800, 520))

    def test_on_closing_exits_cleanly_without_pystray(self):
        desktop_app, _ = _import_desktop_app_with_mocks(has_pystray=False)
        app = desktop_app.ServerMonitorApp(start_minimized=False)
        app.window = mock.MagicMock()
        app._proxy_server = mock.MagicMock()
        app.start_tray()

        self.assertIsNone(app.tray_icon)
        should_close = app.on_closing()

        self.assertTrue(should_close)
        self.assertTrue(app.is_exiting)
        app.window.hide.assert_not_called()

    def test_on_closing_hides_to_tray_when_tray_active(self):
        desktop_app, _ = _import_desktop_app_with_mocks(has_pystray=True)
        app = desktop_app.ServerMonitorApp(start_minimized=False)
        app.window = mock.MagicMock()
        app.tray_icon = mock.MagicMock()

        should_close = app.on_closing()

        self.assertFalse(should_close)
        self.assertFalse(app.is_exiting)
        app.window.hide.assert_called_once()
        app.tray_icon.notify.assert_called_once()

    def test_minimized_startup_uses_native_hidden_without_sleep_thread(self):
        desktop_app, fake_webview = _import_desktop_app_with_mocks(has_pystray=True)
        app = desktop_app.ServerMonitorApp(start_minimized=True)

        fake_window = mock.MagicMock()
        fake_webview.create_window.return_value = fake_window

        with mock.patch.object(app, "start_tray", side_effect=lambda: setattr(app, "tray_icon", mock.MagicMock())), \
             mock.patch.object(app, "background_health_loop") as mock_health_loop, \
             mock.patch.object(app, "_start_local_auth_proxy", return_value="http://127.0.0.1:9999/_boot?t=abc"), \
             mock.patch.object(desktop_app, "compute_window_geometry", return_value=(1161, 618, (800, 520))), \
             mock.patch("threading.Thread") as mock_thread:
            app.run()

        fake_webview.create_window.assert_called_once()
        _, kwargs = fake_webview.create_window.call_args
        self.assertTrue(kwargs.get("hidden"))
        self.assertEqual(kwargs.get("width"), 1161)
        self.assertEqual(kwargs.get("height"), 618)
        self.assertEqual(kwargs.get("min_size"), (800, 520))

        # Ensure only the background health thread was started (no delayed _minimize_init thread)
        thread_targets = [c.kwargs.get("target") for c in mock_thread.call_args_list]
        self.assertEqual(thread_targets, [mock_health_loop])

    def test_autostart_single_ownership_and_app_deprecation(self):
        desktop_app, _ = _import_desktop_app_with_mocks(has_pystray=True)

        fake_winreg = mock.MagicMock()
        fake_winreg.HKEY_CURRENT_USER = 1
        fake_winreg.KEY_SET_VALUE = 2
        fake_winreg.KEY_READ = 4
        fake_winreg.REG_SZ = 1
        fake_key = mock.MagicMock()
        fake_winreg.OpenKey.return_value = fake_key

        with mock.patch.object(desktop_app, "winreg", fake_winreg):
            desktop_app.toggle_windows_autostart(True)

        fake_winreg.SetValueEx.assert_called_once()
        _, reg_name, _, _, cmd = fake_winreg.SetValueEx.call_args[0]
        self.assertEqual(reg_name, "ServerStatusMonitor")
        self.assertIn("desktop_app.py", cmd)
        self.assertIn("--minimized", cmd)

        # Verify app.py delegates to desktop_app.toggle_windows_autostart with DeprecationWarning
        app_src = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
        self.assertNotIn('REG_APP_NAME = "ServerStatusMonitor"', app_src)
        self.assertIn("DeprecationWarning", app_src)
        self.assertIn("from desktop_app import toggle_windows_autostart", app_src)

    def test_desktop_bridge_methods_and_info(self):
        desktop_app, _ = _import_desktop_app_with_mocks(has_pystray=True)
        app = desktop_app.ServerMonitorApp()
        app.tray_icon = mock.MagicMock()
        bridge = desktop_app.DesktopBridge(app)

        for method_name in ("open_terminal", "open_vnc", "open_browser", "notify", "hide_window", "get_desktop_info"):
            self.assertTrue(callable(getattr(bridge, method_name, None)), f"Missing DesktopBridge.{method_name}")

        info = bridge.get_desktop_info()
        self.assertTrue(info["tray_active"])
        self.assertNotIn("192.0.2.10", info["host"])

    def test_no_hardcoded_host_os_or_static_monitor_count(self):
        desktop_src = (REPO_ROOT / "desktop_app.py").read_text(encoding="utf-8")
        web_src = (REPO_ROOT / "web_index.html").read_text(encoding="utf-8")

        for forbidden in ("192.0.2.10", "Ubuntu 24.04 LTS"):
            self.assertNotIn(forbidden, desktop_src)
            self.assertNotIn(forbidden, web_src)

        self.assertNotIn("ALL SYSTEMS OPERATIONAL (6/6)", web_src)
        self.assertNotIn("Monitors: 6/6 Operational", web_src)
        self.assertNotIn("Monitors: 0/6 Offline", web_src)

    def test_legacy_ui_modules_marked_deprecated(self):
        gui_src = (REPO_ROOT / "gui.py").read_text(encoding="utf-8")
        dialog_src = (REPO_ROOT / "resource_inspector_dialog.py").read_text(encoding="utf-8")

        self.assertIn("DEPRECATED", gui_src)
        self.assertIn("DeprecationWarning", gui_src)
        self.assertIn("DEPRECATED", dialog_src)
        self.assertIn("DeprecationWarning", dialog_src)

    def test_windows_launchers_target_desktop_app(self):
        for filename in ("run_monitor.bat", "run_silent.vbs", "create_desktop_shortcut.py"):
            content = (REPO_ROOT / filename).read_text(encoding="utf-8")
            self.assertIn("desktop_app.py", content, f"{filename} should launch desktop_app.py")


if __name__ == "__main__":
    unittest.main()
