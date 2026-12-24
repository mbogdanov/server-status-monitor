import os
import socket
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

# Ensure project root is importable regardless of working directory.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# winsound is Windows-only; provide a lightweight stub when running tests on Linux/macOS.
if "winsound" not in sys.modules:
    try:
        import winsound  # noqa: F401
    except ImportError:
        sys.modules["winsound"] = types.SimpleNamespace(
            Beep=lambda *args, **kwargs: None
        )

import notifier as notifier_module  # noqa: E402
from config import ConfigManager  # noqa: E402
from monitor_engine import MonitorEngine  # noqa: E402
from notifier import Notifier  # noqa: E402


class _FakeConfigManager:
    def __init__(self, values=None):
        self._values = values or {
            "toast_notifications": True,
            "sound_alerts": False,
        }

    def get(self, key, default=None):
        return self._values.get(key, default)


class TestNotifierPowerShellToast(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._incidents_log = os.path.join(self._tmpdir.name, "incidents.log")
        self._log_patcher = mock.patch.object(
            notifier_module, "INCIDENTS_LOG_FILE", self._incidents_log
        )
        self._log_patcher.start()

    def tearDown(self):
        self._log_patcher.stop()
        self._tmpdir.cleanup()

    def _capture_ps_toast(self, action):
        called = threading.Event()
        captured = {}

        def fake_run(cmd, *args, **kwargs):
            captured["cmd"] = cmd
            captured["args"] = args
            captured["kwargs"] = kwargs
            called.set()
            return mock.MagicMock(returncode=0)

        with mock.patch("notifier.subprocess.run", side_effect=fake_run):
            action()
            self.assertTrue(
                called.wait(timeout=5),
                "Timed out waiting for PowerShell toast subprocess.run call",
            )

        return captured

    def test_alert_down_passes_unicode_and_ascii_quotes_via_env_only(self):
        service_name = "web\u2018svc\u2019\u201a\u201b'\"$(calc)"
        reason = "bad\u2018\u2019\u201a\u201b'\" payload; Start-Process calc"
        n = Notifier(_FakeConfigManager(), tray_getter=None)

        with mock.patch.dict(os.environ, {"SSM_EXISTING_VAR": "keep-me"}):
            captured = self._capture_ps_toast(
                lambda: n.alert_down(service_name, reason)
            )

        cmd = captured["cmd"]
        self.assertEqual(cmd[:3], ["powershell", "-NoProfile", "-Command"])
        script = cmd[3]
        self.assertEqual(script, notifier_module._PS_TOAST_SCRIPT)

        for forbidden in (
            "\u2018",
            "\u2019",
            "\u201a",
            "\u201b",
            "$(calc)",
            "Start-Process",
            service_name,
            reason,
        ):
            self.assertNotIn(forbidden, script)

        env = captured["kwargs"]["env"]
        expected_title = f"🔴 ALERT: {service_name} is DOWN!"
        expected_msg = f"{reason}. Check dashboard for details."
        self.assertEqual(env["SSM_TOAST_TITLE"], expected_title)
        self.assertEqual(env["SSM_TOAST_MSG"], expected_msg)
        self.assertEqual(env["SSM_EXISTING_VAR"], "keep-me")
        # Parent environment must not be mutated.
        self.assertNotIn("SSM_TOAST_TITLE", os.environ)
        self.assertNotIn("SSM_TOAST_MSG", os.environ)

    def test_show_toast_coerces_to_str_and_strips_nul_bytes(self):
        n = Notifier(_FakeConfigManager(), tray_getter=None)

        captured = self._capture_ps_toast(
            lambda: n.show_toast("title\x00with\x00nuls", ValueError("err\x00msg"))
        )
        env = captured["kwargs"]["env"]
        self.assertEqual(env["SSM_TOAST_TITLE"], "titlewithnuls")
        self.assertEqual(env["SSM_TOAST_MSG"], "errmsg")
        self.assertNotIn("\x00", env["SSM_TOAST_TITLE"])
        self.assertNotIn("\x00", env["SSM_TOAST_MSG"])

        captured_none = self._capture_ps_toast(
            lambda: n.show_toast(None, 404)
        )
        env_none = captured_none["kwargs"]["env"]
        self.assertEqual(env_none["SSM_TOAST_TITLE"], "")
        self.assertEqual(env_none["SSM_TOAST_MSG"], "404")

    def test_monitor_engine_http_302_unicode_quote_does_not_reach_ps_command(self):
        inert_location = "http://[::1\u2019INERT_PS_MARKER]/"

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def serve_once():
            try:
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    resp = (
                        b"HTTP/1.1 302 Found\r\n"
                        b"Location: "
                        + inert_location.encode("utf-8")
                        + b"\r\n"
                        b"Content-Length: 0\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    conn.sendall(resp)
                finally:
                    conn.close()
            finally:
                srv.close()

        server_thread = threading.Thread(target=serve_once, daemon=True)
        server_thread.start()

        cfg_path = os.path.join(self._tmpdir.name, "config.json")
        cfg = ConfigManager(file_path=cfg_path)
        cfg.config.update(
            {
                "failure_threshold": 1,
                "timeout_seconds": 5,
                "toast_notifications": True,
                "sound_alerts": False,
                "monitors": [
                    {
                        "id": "http-redirect-test",
                        "name": "Local Redirect Test",
                        "type": "http",
                        "target": f"http://127.0.0.1:{port}/",
                        "expected_status": 200,
                        "enabled": True,
                    }
                ],
            }
        )

        n = Notifier(cfg, tray_getter=None)
        engine = MonitorEngine(cfg, n)

        captured = self._capture_ps_toast(engine._run_all_checks)
        server_thread.join(timeout=5)

        cmd = captured["cmd"]
        self.assertEqual(cmd[:3], ["powershell", "-NoProfile", "-Command"])
        ps_command = cmd[3]
        self.assertEqual(ps_command, notifier_module._PS_TOAST_SCRIPT)
        self.assertNotIn("INERT_PS_MARKER", ps_command)
        self.assertNotIn("\u2019", ps_command)

        env = captured["kwargs"]["env"]
        self.assertIn("INERT_PS_MARKER", env["SSM_TOAST_MSG"])
        self.assertIn("\u2019", env["SSM_TOAST_MSG"])


if __name__ == "__main__":
    unittest.main()
