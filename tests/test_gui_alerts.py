import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_gui_module():
    """Import gui.py with lightweight stubs for unavailable UI/OS modules."""
    if "gui" in sys.modules:
        return sys.modules["gui"]

    stubs = {}

    if "tkinter" not in sys.modules:
        try:
            importlib.import_module("tkinter")
        except ImportError:
            tk_mod = types.ModuleType("tkinter")
            mb_mod = types.ModuleType("tkinter.messagebox")
            mb_mod.showinfo = MagicMock()
            mb_mod.showerror = MagicMock()
            mb_mod.askyesno = MagicMock()
            tk_mod.messagebox = mb_mod
            stubs["tkinter"] = tk_mod
            stubs["tkinter.messagebox"] = mb_mod

    if "customtkinter" not in sys.modules:
        try:
            importlib.import_module("customtkinter")
        except ImportError:
            ctk = types.ModuleType("customtkinter")
            ctk.CTk = type("CTk", (), {})
            ctk.CTkToplevel = type("CTkToplevel", (), {})
            ctk.CTkFont = MagicMock()
            ctk.CTkFrame = MagicMock()
            ctk.CTkLabel = MagicMock()
            ctk.CTkEntry = MagicMock()
            ctk.CTkButton = MagicMock()
            ctk.CTkSwitch = MagicMock()
            stubs["customtkinter"] = ctk

    if "winsound" not in sys.modules:
        try:
            importlib.import_module("winsound")
        except ImportError:
            winsound = types.ModuleType("winsound")
            winsound.Beep = MagicMock()
            winsound.MessageBeep = MagicMock()
            winsound.MB_ICONEXCLAMATION = 0x30
            stubs["winsound"] = winsound

    if "requests" not in sys.modules:
        try:
            importlib.import_module("requests")
        except ImportError:
            requests_mod = types.ModuleType("requests")
            requests_mod.get = MagicMock()
            requests_mod.post = MagicMock()
            requests_mod.RequestException = Exception
            stubs["requests"] = requests_mod

    for name, mod in stubs.items():
        sys.modules[name] = mod

    return importlib.import_module("gui")


gui = _load_gui_module()
ServerMonitorGUI = gui.ServerMonitorGUI


class FakeEntry:
    def __init__(self, initial: str = ""):
        self._value = initial

    def get(self) -> str:
        return self._value

    def delete(self, start, end=None):
        self._value = ""

    def insert(self, index, text: str):
        self._value = f"{self._value}{text}"


class FakeSwitch:
    def __init__(self, value: bool = False):
        self._value = bool(value)

    def get(self) -> int:
        return 1 if self._value else 0

    def select(self):
        self._value = True

    def deselect(self):
        self._value = False


class FakeWidget:
    def __init__(self):
        self.config_calls = []
        self.last_config = {}

    def configure(self, **kwargs):
        self.config_calls.append(kwargs)
        self.last_config.update(kwargs)


class ImmediateThread:
    """Synchronous drop-in replacement for threading.Thread in unit tests."""

    def __init__(self, target=None, args=(), kwargs=None, daemon=None):
        self._target = target
        self._args = args
        self._kwargs = kwargs or {}

    def start(self):
        if self._target is not None:
            self._target(*self._args, **self._kwargs)


def _make_gui_stub(email: str = "ops@example.com", sms: str = "", smtp_pass: str = ""):
    instance = object.__new__(ServerMonitorGUI)
    instance.entry_alert_email = FakeEntry(email)
    instance.entry_alert_sms = FakeEntry(sms)
    instance.entry_smtp_pass = FakeEntry(smtp_pass)
    instance.switch_auto_shutdown = FakeSwitch(True)
    instance.lbl_pw_status = FakeWidget()
    instance.btn_save_alerts = FakeWidget()
    instance.btn_test_email = FakeWidget()
    instance.btn_test_sms = FakeWidget()
    instance.btn_test_all = FakeWidget()
    instance.notifier = MagicMock()
    instance.remote_ops = MagicMock()
    instance._fetch_alert_config_async = MagicMock()
    instance.after = lambda _delay, callback: callback()
    instance._alert_email_dirty = False
    instance._alert_auto_shutdown_dirty = False
    instance._last_applied_alert_email = None
    instance._last_applied_auto_shutdown = None
    instance._is_widget_focused = lambda _widget: False
    return instance


class TestAlertHandlersAndSmsConfig(unittest.TestCase):
    def test_colliding_handler_renamed_and_local_handler_calls_notifier(self):
        self.assertFalse(hasattr(ServerMonitorGUI, "_on_test_alert_clicked"))
        self.assertTrue(hasattr(ServerMonitorGUI, "_on_local_test_alert_clicked"))
        self.assertTrue(hasattr(ServerMonitorGUI, "_on_remote_test_alert_clicked"))

        app = _make_gui_stub()
        app._on_local_test_alert_clicked()
        app.notifier.test_alert.assert_called_once_with()

    def test_remote_test_alert_dispatches_all_types_without_type_error(self):
        for test_type, results in [
            ("email", {"email": True}),
            ("sms", {"sms": True}),
            ("all", {"email": True, "sms": True}),
        ]:
            with self.subTest(test_type=test_type):
                app = _make_gui_stub(
                    email="alerts@company.org",
                    sms="555-010-0000",
                )
                app.remote_ops.test_alert.return_value = (True, results)

                with patch.object(gui.threading, "Thread", ImmediateThread), patch.object(
                    gui.messagebox, "showinfo"
                ) as mock_info:
                    app._on_remote_test_alert_clicked(test_type)

                app.remote_ops.test_alert.assert_called_once_with(test_type)
                self.assertEqual(app.btn_test_email.last_config.get("state"), "normal")
                self.assertEqual(app.btn_test_sms.last_config.get("state"), "normal")
                self.assertEqual(app.btn_test_all.last_config.get("state"), "normal")

                mock_info.assert_called_once()
                dialog_msg = mock_info.call_args[0][1]
                self.assertNotIn("510-305-6624", dialog_msg)
                self.assertNotIn("admin@example.com", dialog_msg)
                if "email" in results:
                    self.assertIn("alerts@company.org", dialog_msg)
                if "sms" in results:
                    self.assertIn("555-010-0000", dialog_msg)

    def test_apply_alert_config_formats_default_xfinity_pair_as_phone_number(self):
        app = _make_gui_stub(sms="stale-value")
        app._apply_alert_config(
            {
                "alert_email": "ops@company.org",
                "sms_gateways": [
                    "5550100000@vtext.com",
                    "5550100000@mypixmessages.com",
                ],
                "auto_shutdown_on_critical": False,
                "has_smtp_pass": True,
                "smtp_pass_masked": "••••••••••••1234",
            }
        )

        self.assertEqual(app.entry_alert_email.get(), "ops@company.org")
        self.assertEqual(app.entry_alert_sms.get(), "555-010-0000")
        self.assertEqual(app.switch_auto_shutdown.get(), 0)

    def test_apply_alert_config_preserves_custom_and_non_xfinity_gateways(self):
        app = _make_gui_stub()
        app._apply_alert_config(
            {
                "sms_gateways": [
                    "5550100000@tmomail.net",
                    "5550100000@txt.att.net",
                ]
            }
        )
        self.assertEqual(
            app.entry_alert_sms.get(),
            "5550100000@tmomail.net, 5550100000@txt.att.net",
        )

    def test_apply_alert_config_preserves_single_default_gateway(self):
        app = _make_gui_stub()
        app._apply_alert_config({"sms_gateways": ["5550100000@vtext.com"]})
        self.assertEqual(app.entry_alert_sms.get(), "5550100000@vtext.com")

    def test_apply_alert_config_clears_entry_when_sms_gateways_empty(self):
        app = _make_gui_stub(sms="555-010-0000")
        app._apply_alert_config({"sms_gateways": []})
        self.assertEqual(app.entry_alert_sms.get(), "")

    def test_save_alert_config_expands_formatted_10_digit_phone_number(self):
        for phone_input in [
            "555-010-0000",
            "(555) 010-0000",
            "555 010 0000",
            "5550100000",
        ]:
            with self.subTest(phone_input=phone_input):
                app = _make_gui_stub(email="ops@company.org", sms=phone_input)
                app.remote_ops.update_alert_config.return_value = (True, "OK")

                with patch.object(gui.threading, "Thread", ImmediateThread), patch.object(
                    gui.messagebox, "showinfo"
                ):
                    app._on_save_alert_config_clicked()

                app.remote_ops.update_alert_config.assert_called_once()
                payload = app.remote_ops.update_alert_config.call_args[0][0]
                self.assertEqual(
                    payload["sms_gateways"],
                    ["5550100000@vtext.com", "5550100000@mypixmessages.com"],
                )

    def test_save_alert_config_preserves_custom_comma_separated_gateways(self):
        app = _make_gui_stub(
            email="ops@company.org",
            sms="5550100000@tmomail.net, 5550100000@txt.att.net",
        )
        app.remote_ops.update_alert_config.return_value = (True, "OK")

        with patch.object(gui.threading, "Thread", ImmediateThread), patch.object(
            gui.messagebox, "showinfo"
        ):
            app._on_save_alert_config_clicked()

        payload = app.remote_ops.update_alert_config.call_args[0][0]
        self.assertEqual(
            payload["sms_gateways"],
            ["5550100000@tmomail.net", "5550100000@txt.att.net"],
        )

    def test_save_alert_config_sends_empty_list_when_sms_blank(self):
        app = _make_gui_stub(email="ops@company.org", sms="   ")
        app.remote_ops.update_alert_config.return_value = (True, "OK")

        with patch.object(gui.threading, "Thread", ImmediateThread), patch.object(
            gui.messagebox, "showinfo"
        ):
            app._on_save_alert_config_clicked()

        payload = app.remote_ops.update_alert_config.call_args[0][0]
        self.assertEqual(payload["sms_gateways"], [])

    def test_save_alert_config_rejects_invalid_sms_input_with_error_dialog(self):
        for bad_input in [
            "555-010",
            "not-a-phone",
            "555-010-00001",
            "bad@@vtext.com",
            "5550100000@vtext",
            "5550100000@tmomail.net, 555-010-0000",
        ]:
            with self.subTest(bad_input=bad_input):
                app = _make_gui_stub(email="ops@company.org", sms=bad_input)
                with patch.object(gui.threading, "Thread", ImmediateThread), patch.object(
                    gui.messagebox, "showerror"
                ) as mock_err:
                    app._on_save_alert_config_clicked()

                mock_err.assert_called_once()
                app.remote_ops.update_alert_config.assert_not_called()
                self.assertEqual(app.btn_save_alerts.config_calls, [])


if __name__ == "__main__":
    unittest.main()
