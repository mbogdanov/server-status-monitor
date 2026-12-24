"""
Comprehensive tests for single polling coordinator, per-endpoint in-flight guards,
thread-safe UI queue, alert form dirty/focus guards, snapshot-gated list rebuilds
with scroll restoration, IpThreatInspectorDialog async ban/close guards, and
ResourceBreakdownDialog tab-switch race guard & safe RSS parsing.
"""

import os
import sys
import threading
import time
import tkinter as tk
import types
import unittest
from unittest.mock import MagicMock, patch

# Ensure repository root is importable
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


# ---------------------------------------------------------------------------
# Lightweight CustomTkinter stub with strict main-thread after() enforcement
# ---------------------------------------------------------------------------

class _FakeCanvas:
    def __init__(self):
        self._y = 0.0
        self.moveto_calls = []

    def yview(self):
        return (self._y, min(1.0, self._y + 0.3))

    def yview_moveto(self, pos):
        self._y = float(pos)
        self.moveto_calls.append(float(pos))

    def update_idletasks(self):
        pass


class _FakeWidget:
    def __init__(self, master=None, **kwargs):
        self.master = master
        self._config = dict(kwargs)
        self._children = []
        self._destroyed = False
        self._bindings = {}
        self.destroy_count = 0
        if master is not None and hasattr(master, "_children"):
            master._children.append(self)

    def pack(self, **kwargs):
        return self

    def pack_forget(self):
        return self

    def grid(self, **kwargs):
        return self

    def grid_columnconfigure(self, *args, **kwargs):
        pass

    def configure(self, **kwargs):
        if self._destroyed:
            raise tk.TclError("invalid command name: widget destroyed")
        self._config.update(kwargs)

    def cget(self, key):
        if self._destroyed:
            raise tk.TclError("invalid command name: widget destroyed")
        return self._config.get(key, "")

    def bind(self, event, callback):
        self._bindings[event] = callback

    def winfo_children(self):
        return [c for c in self._children if not c._destroyed]

    def winfo_exists(self):
        return not getattr(self, "_destroyed", False)

    def winfo_width(self):
        return 1020

    def winfo_height(self):
        return 800

    def winfo_rootx(self):
        return 100

    def winfo_rooty(self):
        return 100

    def update_idletasks(self):
        pass

    def destroy(self):
        self._destroyed = True
        self.destroy_count = getattr(self, "destroy_count", 0) + 1
        for c in list(getattr(self, "_children", [])):
            c.destroy()


class _FakeEntry(_FakeWidget):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._value = ""
        self._entry = object()

    def get(self):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        return self._value

    def delete(self, start, end=None):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._value = ""

    def insert(self, index, text):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._value = str(text)

    def trigger_event(self, event_name):
        cb = self._bindings.get(event_name)
        if cb:
            cb(None)


class _FakeSwitch(_FakeWidget):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._selected = False
        self._canvas = object()

    def get(self):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        return 1 if self._selected else 0

    def select(self):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._selected = True

    def deselect(self):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._selected = False

    def user_toggle(self):
        self._selected = not self._selected
        cmd = self._config.get("command")
        if cmd:
            cmd()


class _FakeTextbox(_FakeWidget):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._text = ""

    def delete(self, start, end=None):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._text = ""

    def insert(self, index, text):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._text += str(text)

    def see(self, index):
        pass

    def get_all(self):
        return self._text


class _FakeProgressBar(_FakeWidget):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._progress = 0.0

    def set(self, val):
        if self._destroyed:
            raise tk.TclError("widget destroyed")
        self._progress = val


class _FakeScrollableFrame(_FakeWidget):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._parent_canvas = _FakeCanvas()


class _FakeTabview(_FakeWidget):
    def __init__(self, master=None, **kwargs):
        super().__init__(master, **kwargs)
        self._tabs = {}

    def add(self, name):
        tab = _FakeWidget(self)
        self._tabs[name] = tab
        return tab

    def tab(self, name):
        return self._tabs[name]

    def set(self, name):
        self._active = name


class _FakeRootBase(_FakeWidget):
    def __init__(self, *args, **kwargs):
        super().__init__(None)
        self._after_seq = 0
        self._active_timers = {}  # id -> (delay_ms, callback)
        self._focused_widget = None
        self._cross_thread_after_calls = []

    def title(self, *args):
        pass

    def geometry(self, *args):
        pass

    def minsize(self, *args):
        pass

    def iconbitmap(self, *args):
        pass

    def protocol(self, *args):
        pass

    def transient(self, *args):
        pass

    def grab_set(self):
        pass

    def attributes(self, *args):
        pass

    def withdraw(self):
        pass

    def deiconify(self):
        pass

    def lift(self):
        pass

    def focus_force(self):
        pass

    def focus_get(self):
        return self._focused_widget

    def after(self, delay_ms, callback):
        if threading.current_thread() is not threading.main_thread():
            self._cross_thread_after_calls.append((delay_ms, callback))
            raise AssertionError("Tkinter after() called from non-main thread!")
        self._after_seq += 1
        timer_id = f"after#{self._after_seq}"
        self._active_timers[timer_id] = (delay_ms, callback)
        return timer_id

    def after_cancel(self, timer_id):
        self._active_timers.pop(timer_id, None)


def _install_fake_ctk():
    fake_ctk = types.ModuleType("customtkinter")
    fake_ctk.CTk = _FakeRootBase
    fake_ctk.CTkToplevel = _FakeRootBase
    fake_ctk.CTkFrame = _FakeWidget
    fake_ctk.CTkLabel = _FakeWidget
    fake_ctk.CTkButton = _FakeWidget
    fake_ctk.CTkEntry = _FakeEntry
    fake_ctk.CTkSwitch = _FakeSwitch
    fake_ctk.CTkTextbox = _FakeTextbox
    fake_ctk.CTkProgressBar = _FakeProgressBar
    fake_ctk.CTkScrollableFrame = _FakeScrollableFrame
    fake_ctk.CTkTabview = _FakeTabview
    fake_ctk.CTkOptionMenu = _FakeWidget
    fake_ctk.CTkCheckBox = _FakeSwitch
    fake_ctk.CTkFont = lambda **kwargs: kwargs
    fake_ctk.set_appearance_mode = lambda mode: None
    fake_ctk.set_default_color_theme = lambda theme: None
    sys.modules["customtkinter"] = fake_ctk


_install_fake_ctk()

for _mod_name in ("requests", "winsound"):
    try:
        __import__(_mod_name)
    except ImportError:
        sys.modules[_mod_name] = types.ModuleType(_mod_name)

import gui  # noqa: E402
import resource_inspector_dialog  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers for constructing lightweight GUI / dialog instances
# ---------------------------------------------------------------------------

def _make_stub_gui(remote_ops=None):
    """Create a ServerMonitorGUI instance without building all widgets, or with minimal widgets."""
    app = object.__new__(gui.ServerMonitorGUI)
    _FakeRootBase.__init__(app)

    app.config_manager = MagicMock()
    app.config_manager.get.return_value = False
    app.monitor_engine = MagicMock()
    app.monitor_engine.next_check_countdown = 10
    app.monitor_engine.is_rebooting = False
    app.notifier = MagicMock()
    app.remote_ops = remote_ops or MagicMock()
    app.on_exit_callback = None
    app.on_toggle_autostart = None

    app.service_cards = {}
    app.current_results = []
    app.threat_intel_cache = {}
    app._is_closing = False
    app._polling_after_id = None
    app._ui_queue_after_id = None
    app._countdown_after_id = None
    app._ui_queue = gui.queue.Queue()
    app._inflight_lock = threading.Lock()
    app._inflight_endpoints = set()
    app._list_snapshots = {}
    app._alert_email_dirty = False
    app._alert_auto_shutdown_dirty = False
    app._last_applied_alert_email = None
    app._last_applied_auto_shutdown = None

    # Widgets used by rendering / form methods
    app.lbl_countdown = _FakeWidget(app)
    app.lbl_telemetry = _FakeWidget(app, text="CPU: 0.1 • 🛡️ Bans: 0")
    app.lbl_threat_attacks24h = _FakeWidget(app)
    app.lbl_threat_bans = _FakeWidget(app)
    app.lbl_threat_country = _FakeWidget(app)
    app.lbl_threat_target = _FakeWidget(app)
    app.lbl_active_bans_title = _FakeWidget(app)
    app.txt_attack_feed = _FakeTextbox(app)

    app.scroll_attackers = _FakeScrollableFrame(app)
    app.scroll_targets = _FakeScrollableFrame(app)
    app.scroll_countries = _FakeScrollableFrame(app)
    app.scroll_bans = _FakeScrollableFrame(app)
    app.scroll_sessions = _FakeScrollableFrame(app)
    app.scroll_integrity_alerts = _FakeScrollableFrame(app)
    app.scroll_alerts_outer = _FakeScrollableFrame(app)
    app.frame_registered_users = _FakeWidget(app.scroll_alerts_outer)

    app.lbl_fim_files_count = _FakeWidget(app)
    app.lbl_sessions_count = _FakeWidget(app)
    app.lbl_reg_count_badge = _FakeWidget(app)
    app.lbl_pw_status = _FakeWidget(app)

    app.entry_alert_email = _FakeEntry(app)
    app.entry_alert_email.insert(0, "admin@example.com")
    app.entry_alert_email.bind("<KeyRelease>", app._mark_alert_email_dirty)
    app.entry_alert_email.bind("<<Paste>>", app._mark_alert_email_dirty)
    app.entry_alert_email.bind("<<Cut>>", app._mark_alert_email_dirty)

    app.entry_smtp_pass = _FakeEntry(app)
    app.switch_auto_shutdown = _FakeSwitch(app, command=app._mark_alert_auto_shutdown_dirty)
    app.switch_auto_shutdown.select()
    app.btn_save_alerts = _FakeWidget(app)
    return app


def _wait_until(predicate, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class PollingAndDialogGuardsTests(unittest.TestCase):
    # ---------------------------------------------------------------------------
    # 1. Single polling coordinator & timer lifecycle tests (Req 1 & 2)
    # ---------------------------------------------------------------------------

    def test_single_polling_coordinator_no_compounding_timers(self):
        remote_ops = MagicMock()
        remote_ops.get_server_stats.return_value = {"load_1m": "0.2"}
        remote_ops.get_threat_intelligence.return_value = {"total_attacks": 1}
        remote_ops.get_integrity_status.return_value = {"watched_files_count": 10}
        remote_ops.get_alert_config.return_value = {"alert_email": "admin@example.com"}
        remote_ops.get_registered_users.return_value = []

        app = _make_stub_gui(remote_ops)
        app._drain_ui_queue()
        app._schedule_telemetry_polling()

        # Wait for all 5 initial workers to complete
        self.assertTrue(_wait_until(lambda: len(app._inflight_endpoints) == 0))
        app._drain_ui_queue()

        # Exactly ONE 15s polling timer should be scheduled (never a 30s threat intel timer)
        polling_timers = [
            (tid, delay) for tid, (delay, cb) in app._active_timers.items()
            if delay >= 15000
        ]
        self.assertEqual(len(polling_timers), 1)
        self.assertEqual(polling_timers[0][1], 15000)
        self.assertEqual(app._polling_after_id, polling_timers[0][0])

        # Trigger manual refreshes & additional coordinator ticks
        for _ in range(5):
            app._fetch_threat_intel_async()
            self.assertTrue(_wait_until(lambda: "threat_intel" not in app._inflight_endpoints))
            app._drain_ui_queue()

        app._schedule_telemetry_polling()
        self.assertTrue(_wait_until(lambda: len(app._inflight_endpoints) == 0))
        app._drain_ui_queue()

        polling_timers_after = [
            (tid, delay) for tid, (delay, cb) in app._active_timers.items()
            if delay >= 15000
        ]
        self.assertEqual(len(polling_timers_after), 1)
        self.assertEqual(app._cross_thread_after_calls, [])

        # Destroying the app cancels all scheduled timers
        app.destroy()
        self.assertIsNone(app._polling_after_id)
        self.assertIsNone(app._ui_queue_after_id)
        self.assertIsNone(app._countdown_after_id)
        self.assertEqual(len(app._active_timers), 0)

    # ---------------------------------------------------------------------------
    # 2. Per-endpoint in-flight guards (Req 3)
    # ---------------------------------------------------------------------------

    def test_per_endpoint_inflight_guards_skip_duplicates_and_release_on_error(self):
        gate = threading.Event()
        call_counts = {
            "telemetry": 0,
            "threat_intel": 0,
            "integrity": 0,
            "alert_config": 0,
            "registrations": 0,
        }

        def slow_call(name, fail=False):
            call_counts[name] += 1
            gate.wait(timeout=2.0)
            if fail:
                raise RuntimeError("boom")
            return {}

        remote_ops = MagicMock()
        remote_ops.get_server_stats.side_effect = lambda: slow_call("telemetry")
        remote_ops.get_threat_intelligence.side_effect = lambda: slow_call("threat_intel", fail=True)
        remote_ops.get_integrity_status.side_effect = lambda: slow_call("integrity")
        remote_ops.get_alert_config.side_effect = lambda: slow_call("alert_config")
        remote_ops.get_registered_users.side_effect = lambda: slow_call("registrations")

        app = _make_stub_gui(remote_ops)

        # First round starts all 5 requests
        app._fetch_telemetry_async()
        app._fetch_threat_intel_async()
        app._fetch_integrity_data_async()
        app._fetch_alert_config_async()
        app._fetch_registrations_async()

        # Second overlapping round must be skipped for all 5 endpoints
        app._fetch_telemetry_async()
        app._fetch_threat_intel_async()
        app._fetch_integrity_data_async()
        app._fetch_alert_config_async()
        app._fetch_registrations_async()

        self.assertTrue(_wait_until(lambda: all(v == 1 for v in call_counts.values())))
        self.assertEqual(len(app._inflight_endpoints), 5)

        # Release gate; even the failing threat_intel call must release its guard
        gate.set()
        self.assertTrue(_wait_until(lambda: len(app._inflight_endpoints) == 0))
        self.assertTrue(all(v == 1 for v in call_counts.values()))

        # After completion, a subsequent fetch is allowed again
        app._fetch_threat_intel_async()
        self.assertTrue(_wait_until(lambda: call_counts["threat_intel"] == 2))
        self.assertTrue(_wait_until(lambda: "threat_intel" not in app._inflight_endpoints))

    # ---------------------------------------------------------------------------
    # 3. Alert config dirty-state and focus guards (Req 5)
    # ---------------------------------------------------------------------------

    def test_alert_config_preserves_unsaved_edits_and_syncs_after_save(self):
        remote_ops = MagicMock()
        remote_ops.update_alert_config.return_value = (True, "ok")
        remote_ops.get_alert_config.return_value = {
            "alert_email": "saved@example.com",
            "auto_shutdown_on_critical": False,
            "has_smtp_pass": True,
            "smtp_pass_masked": "****",
        }

        app = _make_stub_gui(remote_ops)

        # Initial poll populates fields
        app._apply_alert_config({
            "alert_email": "server@example.com",
            "auto_shutdown_on_critical": True,
        })
        self.assertEqual(app.entry_alert_email.get(), "server@example.com")
        self.assertTrue(bool(app.switch_auto_shutdown.get()))

        # Operator focuses email and starts typing
        app._focused_widget = app.entry_alert_email._entry
        app.entry_alert_email.delete(0, "end")
        app.entry_alert_email.insert(0, "saved@example.com")
        app.entry_alert_email.trigger_event("<KeyRelease>")

        # Operator toggles auto-shutdown switch
        app.switch_auto_shutdown.user_toggle()
        self.assertFalse(bool(app.switch_auto_shutdown.get()))

        # Operator blurs email without saving; background polls arrive with old server data
        app._focused_widget = None
        for _ in range(3):
            app._apply_alert_config({
                "alert_email": "server@example.com",
                "auto_shutdown_on_critical": True,
            })
        self.assertEqual(app.entry_alert_email.get(), "saved@example.com")
        self.assertFalse(bool(app.switch_auto_shutdown.get()))

        # Now operator clicks Save -> succeeds -> dirty flags cleared -> server sync applies
        with patch.object(gui, "messagebox"):
            app._on_save_alert_config_clicked()
            self.assertTrue(_wait_until(lambda: not app._ui_queue.empty()))
            app._drain_ui_queue()
            self.assertTrue(_wait_until(lambda: remote_ops.get_alert_config.call_count >= 1 and "alert_config" not in app._inflight_endpoints))
            app._drain_ui_queue()

        self.assertFalse(app._alert_email_dirty)
        self.assertFalse(app._alert_auto_shutdown_dirty)
        self.assertEqual(app.entry_alert_email.get(), "saved@example.com")
        self.assertFalse(bool(app.switch_auto_shutdown.get()))

        # Subsequent server-side change now syncs cleanly because form is clean
        app._apply_alert_config({
            "alert_email": "new-server@example.com",
            "auto_shutdown_on_critical": True,
        })
        self.assertEqual(app.entry_alert_email.get(), "new-server@example.com")
        self.assertTrue(bool(app.switch_auto_shutdown.get()))

    def test_alert_config_focus_guard_blocks_overwrite_before_keyrelease(self):
        app = _make_stub_gui()
        app._apply_alert_config({
            "alert_email": "initial@example.com",
            "auto_shutdown_on_critical": True,
        })
        app._focused_widget = app.entry_alert_email._entry
        app._apply_alert_config({
            "alert_email": "overwrite@example.com",
            "auto_shutdown_on_critical": False,
        })
        self.assertEqual(app.entry_alert_email.get(), "initial@example.com")

    # ---------------------------------------------------------------------------
    # 4. Snapshot gating & scroll restoration for all 7 list views (Req 6)
    # ---------------------------------------------------------------------------

    def test_seven_list_views_skip_unchanged_rebuilds_and_restore_scroll_on_change(self):
        app = _make_stub_gui()

        threat_payload = {
            "total_attacks": 100,
            "attacks_24h": 50,
            "active_bans_count": 1,
            "top_ips": [{"ip": "1.2.3.4", "country": "US", "count": 42, "is_banned": False}],
            "top_targets": [{"target": "root", "count": 20}],
            "top_countries": [{"country": "US", "count": 42}],
            "recent_feed": [],
            "active_bans": [{"ip": "5.6.7.8", "country": "DE", "jail": "sshd"}],
        }
        integrity_payload = {
            "watched_files_count": 4000,
            "active_sessions": [{"remote_ip": "10.0.0.1", "pid": 123, "user": "root", "is_trusted": True}],
            "recent_alerts": [{"@timestamp": "2026-01-01T00:00:00", "severity": "HIGH", "details": "modified"}],
        }
        users_payload = [
            {"id": 1, "gamertag": "neo", "real_name": "Thomas", "email": "neo@example.com", "created_at": "2026-01-01"}
        ]

        # Initial render populates all 7 containers
        app._apply_threat_intel(threat_payload)
        app._apply_integrity_data(integrity_payload)
        app._apply_registered_users(users_payload)

        initial_children = {
            "attackers": list(app.scroll_attackers.winfo_children()),
            "targets": list(app.scroll_targets.winfo_children()),
            "countries": list(app.scroll_countries.winfo_children()),
            "bans": list(app.scroll_bans.winfo_children()),
            "sessions": list(app.scroll_sessions.winfo_children()),
            "alerts": list(app.scroll_integrity_alerts.winfo_children()),
            "users": list(app.frame_registered_users.winfo_children()),
        }
        self.assertTrue(all(len(v) > 0 for v in initial_children.values()))

        # Simulate operator scrolling halfway down each scrollable view
        for sf in (
            app.scroll_attackers,
            app.scroll_targets,
            app.scroll_countries,
            app.scroll_bans,
            app.scroll_sessions,
            app.scroll_integrity_alerts,
            app.scroll_alerts_outer,
        ):
            sf._parent_canvas._y = 0.45

        # Re-apply IDENTICAL payloads -> zero children destroyed or recreated!
        app._apply_threat_intel(threat_payload)
        app._apply_integrity_data(integrity_payload)
        app._apply_registered_users(users_payload)

        self.assertEqual(list(app.scroll_attackers.winfo_children()), initial_children["attackers"])
        self.assertEqual(list(app.scroll_targets.winfo_children()), initial_children["targets"])
        self.assertEqual(list(app.scroll_countries.winfo_children()), initial_children["countries"])
        self.assertEqual(list(app.scroll_bans.winfo_children()), initial_children["bans"])
        self.assertEqual(list(app.scroll_sessions.winfo_children()), initial_children["sessions"])
        self.assertEqual(list(app.scroll_integrity_alerts.winfo_children()), initial_children["alerts"])
        self.assertEqual(list(app.frame_registered_users.winfo_children()), initial_children["users"])

        # Now apply UPDATED payloads -> containers rebuild AND restore yview to 0.45
        threat_payload_v2 = {
            **threat_payload,
            "top_ips": [{"ip": "1.2.3.4", "country": "US", "count": 99, "is_banned": True}],
            "top_targets": [{"target": "admin", "count": 30}],
            "top_countries": [{"country": "FR", "count": 99}],
            "active_bans": [{"ip": "1.2.3.4", "country": "US", "jail": "sshd"}],
        }
        integrity_payload_v2 = {
            "watched_files_count": 4001,
            "active_sessions": [{"remote_ip": "10.0.0.2", "pid": 456, "user": "root", "is_trusted": False}],
            "recent_alerts": [{"@timestamp": "2026-01-02T00:00:00", "severity": "CRITICAL", "details": "tampered"}],
        }
        users_payload_v2 = users_payload + [
            {"id": 2, "gamertag": "trinity", "real_name": "T", "email": "t@example.com", "created_at": "2026-01-02"}
        ]

        app._apply_threat_intel(threat_payload_v2)
        app._apply_integrity_data(integrity_payload_v2)
        app._apply_registered_users(users_payload_v2)

        for sf in (
            app.scroll_attackers,
            app.scroll_targets,
            app.scroll_countries,
            app.scroll_bans,
            app.scroll_sessions,
            app.scroll_integrity_alerts,
            app.scroll_alerts_outer,
        ):
            self.assertAlmostEqual(sf._parent_canvas.moveto_calls[-1], 0.45)

    # ---------------------------------------------------------------------------
    # 5. IpThreatInspectorDialog async ban/unban & close guards (Req 7 & 8)
    # ---------------------------------------------------------------------------

    def test_ip_threat_inspector_async_ban_toggle_and_close_guards(self):
        ban_started = threading.Event()
        ban_release = threading.Event()
        ban_thread_ids = []

        remote_ops = MagicMock()
        remote_ops.get_ip_info.return_value = {
            "is_banned": False,
            "entity_type": "Cloud VPS",
            "total_attacks": 10,
        }
        remote_ops.traceroute_ip.return_value = (True, "1 hop")

        def slow_ban(ip):
            ban_thread_ids.append(threading.current_thread().ident)
            ban_started.set()
            ban_release.wait(timeout=2.0)
            return True, "banned"

        remote_ops.ban_attacker_ip.side_effect = slow_ban

        parent = _FakeRootBase()
        on_action = MagicMock()
        dlg = gui.IpThreatInspectorDialog(parent, "203.0.113.5", remote_ops, on_action_callback=on_action)

        # Wait for intel fetch and drain on main thread
        self.assertTrue(_wait_until(lambda: not dlg._ui_queue.empty()))
        dlg._drain_ui_queue()
        self.assertFalse(dlg.intel_data["is_banned"])

        # Trigger Ban toggle -> must return immediately without blocking main thread
        with patch.object(gui.messagebox, "askyesno", return_value=True):
            dlg._handle_ban_toggle()

        self.assertTrue(ban_started.wait(timeout=1.0))
        self.assertNotEqual(ban_thread_ids[0], threading.main_thread().ident)
        self.assertEqual(dlg.btn_toggle_ban.cget("state"), "disabled")
        self.assertIn("Banning", dlg.btn_toggle_ban.cget("text"))

        # Release remote ban call and drain UI queue
        ban_release.set()
        self.assertTrue(_wait_until(lambda: not dlg._ui_queue.empty()))
        dlg._drain_ui_queue()

        self.assertTrue(dlg.intel_data["is_banned"])
        self.assertEqual(dlg.btn_toggle_ban.cget("state"), "normal")
        self.assertEqual(dlg.btn_toggle_ban.cget("text"), "✅ Unban IP")
        self.assertEqual(on_action.call_count, 1)
        self.assertEqual(dlg._cross_thread_after_calls, [])

        # Closing dialog mid-flight during traceroute / intel / ban raises zero TclError
        dlg.destroy()
        dlg._render_intel({"is_banned": True})
        dlg._execute_traceroute_async()
        dlg._handle_ban_toggle()
        dlg._drain_ui_queue()
        self.assertIsNone(dlg._ui_queue_after_id)

    def test_ip_threat_inspector_close_during_inflight_callbacks_no_tclerror(self):
        intel_gate = threading.Event()
        trace_gate = threading.Event()
        ban_gate = threading.Event()

        remote_ops = MagicMock()
        remote_ops.get_ip_info.side_effect = lambda ip: (intel_gate.wait(2.0), {"is_banned": False})[1]
        remote_ops.traceroute_ip.side_effect = lambda ip: (trace_gate.wait(2.0), (True, "ok"))[1]
        remote_ops.ban_attacker_ip.side_effect = lambda ip: (ban_gate.wait(2.0), (True, "ok"))[1]

        parent = _FakeRootBase()
        dlg = gui.IpThreatInspectorDialog(parent, "198.51.100.7", remote_ops)

        # Close immediately while intel worker is still blocked
        dlg.destroy()
        intel_gate.set()
        trace_gate.set()
        ban_gate.set()
        time.sleep(0.05)

        # Draining queue after destroy must not raise TclError
        dlg._drain_ui_queue()
        self.assertEqual(dlg._cross_thread_after_calls, [])

    # ---------------------------------------------------------------------------
    # 6. ResourceBreakdownDialog tab race guard & safe RSS parsing (Req 9 & 10)
    # ---------------------------------------------------------------------------

    def test_resource_breakdown_dialog_discards_stale_tab_responses(self):
        cpu_gate = threading.Event()
        ram_gate = threading.Event()

        cpu_data = {"load_1m": "1.2", "cores": 4, "load_pct": "30%", "processes": []}
        ram_data = {
            "summary": {"used": "4GB", "total": "8GB", "pct": "50%"},
            "processes": [{"pid": "10", "user": "root", "rss": "512 MB", "mem": "6%", "cpu": "1%", "name": "py", "cmd": "py"}],
        }

        def fake_breakdown(res_type):
            if res_type == "cpu":
                cpu_gate.wait(timeout=2.0)
                return cpu_data
            if res_type == "ram":
                ram_gate.wait(timeout=2.0)
                return ram_data
            return {}

        remote_ops = MagicMock()
        remote_ops.get_resource_breakdown.side_effect = fake_breakdown

        parent = _FakeRootBase()
        dlg = resource_inspector_dialog.ResourceBreakdownDialog(parent, res_type="cpu", remote_ops=remote_ops)
        first_gen = dlg._request_generation

        # Rapidly switch to RAM tab before CPU response arrives
        dlg.switch_resource("ram")
        second_gen = dlg._request_generation
        self.assertEqual(second_gen, first_gen + 1)

        # RAM responds first, then slow stale CPU responds later
        ram_gate.set()
        self.assertTrue(_wait_until(lambda: not dlg._ui_queue.empty()))
        dlg._drain_ui_queue()
        self.assertIn("RAM Usage", dlg.lbl_hdr_metric.cget("text"))

        cpu_gate.set()
        time.sleep(0.05)
        dlg._drain_ui_queue()

        # Active tab MUST still show RAM data, never overwritten by stale CPU response
        self.assertEqual(dlg.current_type, "ram")
        self.assertIn("RAM Usage", dlg.lbl_hdr_metric.cget("text"))
        self.assertEqual(dlg._cross_thread_after_calls, [])

        # Direct call with mismatched res_type is also discarded
        dlg._render_data("cpu", cpu_data)
        self.assertIn("RAM Usage", dlg.lbl_hdr_metric.cget("text"))

        dlg.destroy()
        self.assertIsNone(dlg._ui_queue_after_id)

    def test_rss_badge_color_helper_handles_valid_and_malformed_values(self):
        cases = [
            ("1.5 GB", "#9333ea"),
            ("512 MB", "#0284c7"),
            ("251.4 MB", "#0284c7"),
            ("250 MB", "#334155"),
            ("120 MB", "#334155"),
            ("--", "#334155"),
            ("", "#334155"),
            ("N/A MB", "#334155"),
            ("MB", "#334155"),
            ("nan MB", "#334155"),
            ("inf MB", "#334155"),
            (None, "#334155"),
            (12345, "#334155"),
        ]
        for rss_val, expected_color in cases:
            with self.subTest(rss_val=rss_val):
                self.assertEqual(
                    resource_inspector_dialog._get_rss_badge_color(rss_val),
                    expected_color,
                )

    def test_render_ram_handles_malformed_rss_strings_without_crashing(self):
        remote_ops = MagicMock()
        remote_ops.get_resource_breakdown.return_value = None

        parent = _FakeRootBase()
        dlg = resource_inspector_dialog.ResourceBreakdownDialog(parent, res_type="ram", remote_ops=remote_ops)
        dlg._render_ram({
            "summary": {"used": "2GB", "total": "8GB", "pct": "25%"},
            "processes": [
                {"pid": "1", "user": "root", "rss": "--", "mem": "0%", "cpu": "0%", "name": "a", "cmd": "a"},
                {"pid": "2", "user": "root", "rss": "", "mem": "0%", "cpu": "0%", "name": "b", "cmd": "b"},
                {"pid": "3", "user": "root", "rss": "N/A MB", "mem": "0%", "cpu": "0%", "name": "c", "cmd": "c"},
                {"pid": "4", "user": "root", "rss": None, "mem": "0%", "cpu": "0%", "name": "d", "cmd": "d"},
            ],
        })
        self.assertIn("RAM Usage", dlg.lbl_hdr_metric.cget("text"))
        dlg.destroy()


if __name__ == "__main__":
    unittest.main()
