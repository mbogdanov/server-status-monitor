"""
Headless regression tests for ServerMonitorGUI periodic polling scheduler,
in-flight worker deduplication guards, and timer cleanup on destroy.
"""

import heapq
import importlib
import sys
import threading
import types
import unittest
from unittest.mock import MagicMock, patch


def _import_gui_module():
    """Import gui.py in headless/non-Windows environments without optional deps installed."""
    if "gui" in sys.modules:
        return sys.modules["gui"]

    if "customtkinter" not in sys.modules:
        try:
            importlib.import_module("customtkinter")
        except ModuleNotFoundError:
            stub = types.ModuleType("customtkinter")

            class _DummyBase:
                def __init__(self, *args, **kwargs):
                    pass

                def destroy(self):
                    pass

            stub.CTk = _DummyBase
            stub.CTkToplevel = _DummyBase
            stub.CTkFrame = _DummyBase
            stub.CTkLabel = _DummyBase
            stub.CTkButton = _DummyBase
            stub.CTkFont = lambda *a, **k: None
            stub.set_appearance_mode = lambda *a, **k: None
            stub.set_default_color_theme = lambda *a, **k: None
            sys.modules["customtkinter"] = stub

    for optional_mod in ("requests", "winsound"):
        if optional_mod not in sys.modules:
            try:
                importlib.import_module(optional_mod)
            except ModuleNotFoundError:
                sys.modules[optional_mod] = types.ModuleType(optional_mod)

    return importlib.import_module("gui")


class VirtualClockHarness:
    """Deterministic virtual-clock Tkinter after()/after_cancel() harness."""

    def __init__(self):
        self.now_ms = 0
        self._seq = 0
        self._heap = []  # (fire_at_ms, seq, handle, callback)
        self._active = {}  # handle -> (fire_at_ms, callback)
        self.cancelled_handles = []
        self.delayed_after_threads = []
        self._lock = threading.Lock()

    def after(self, delay_ms, callback):
        with self._lock:
            if delay_ms > 0:
                self.delayed_after_threads.append(
                    (threading.current_thread().ident, delay_ms, callback)
                )
            self._seq += 1
            handle = f"after#{self._seq}"
            fire_at = self.now_ms + int(delay_ms)
            self._active[handle] = (fire_at, callback)
            heapq.heappush(self._heap, (fire_at, self._seq, handle, callback))
            return handle

    def after_cancel(self, handle):
        with self._lock:
            self.cancelled_handles.append(handle)
            self._active.pop(handle, None)

    @property
    def pending_count(self):
        with self._lock:
            return len(self._active)

    def pending_polling_count(self, polling_callbacks):
        with self._lock:
            return sum(
                1 for (_, cb) in self._active.values() if cb in polling_callbacks
            )

    def drain_immediate(self):
        """Run all due (delay == 0 / fire_at <= now_ms) callbacks."""
        while True:
            with self._lock:
                while self._heap and self._heap[0][2] not in self._active:
                    heapq.heappop(self._heap)
                if not self._heap or self._heap[0][0] > self.now_ms:
                    break
                _, _, handle, cb = heapq.heappop(self._heap)
                self._active.pop(handle, None)
            cb()

    def step_next(self, max_time_ms):
        """Advance virtual clock to the next scheduled callback <= max_time_ms and execute it."""
        with self._lock:
            while self._heap and self._heap[0][2] not in self._active:
                heapq.heappop(self._heap)
            if not self._heap or self._heap[0][0] > max_time_ms:
                return False
            fire_at, _, handle, cb = heapq.heappop(self._heap)
            self._active.pop(handle, None)
            self.now_ms = fire_at
        cb()
        return True


def _make_headless_gui(gui_module, clock: VirtualClockHarness, remote_ops):
    """Create a ServerMonitorGUI instance without initializing a real Tk display."""
    app = gui_module.ServerMonitorGUI.__new__(gui_module.ServerMonitorGUI)
    app.remote_ops = remote_ops
    app.monitor_engine = MagicMock()
    app.monitor_engine.next_check_countdown = 10
    app.monitor_engine.is_rebooting = False
    app.notifier = MagicMock()
    app.config_manager = MagicMock()
    app.btn_refresh = MagicMock()
    app.lbl_countdown = MagicMock()
    app.lbl_telemetry = MagicMock()
    app.threat_intel_cache = {}

    # Scheduler & in-flight state matching ServerMonitorGUI.__init__
    app._is_destroyed = False
    app._polling_after_id = None
    app._countdown_after_id = None
    app._polling_tick_count = 0
    app._in_flight_lock = threading.Lock()
    app._telemetry_in_flight = False
    app._threat_intel_in_flight = False
    app._integrity_in_flight = False
    app._alert_config_in_flight = False
    app._registrations_in_flight = False

    # Bind virtual clock & stub UI appliers
    app.after = clock.after
    app.after_cancel = clock.after_cancel
    app._apply_telemetry = MagicMock()
    app._apply_threat_intel = MagicMock()
    app._apply_integrity_data = MagicMock()
    app._apply_alert_config = MagicMock()
    app._apply_registered_users = MagicMock()
    return app


def _track_threads():
    """Context manager that tracks all threads started via threading.Thread so tests can join them."""
    started = []
    real_thread = threading.Thread

    class _TrackedThread(real_thread):
        def start(self):
            started.append(self)
            return super().start()

    patcher = patch.object(threading, "Thread", _TrackedThread)

    def join_all(timeout=5.0):
        while started:
            t = started.pop(0)
            t.join(timeout=timeout)
            if t.is_alive():
                raise TimeoutError(f"Worker thread {t.name} did not finish in time")

    return patcher, join_all


class TestGuiSchedulerAndInFlightGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = _import_gui_module()

    def _build_recording_remote_ops(self, clock: VirtualClockHarness):
        call_log = []  # (virtual_time_ms, method_name)
        log_lock = threading.Lock()

        def _record(name, result):
            def _fn(*args, **kwargs):
                with log_lock:
                    call_log.append((clock.now_ms, name))
                return result

            return _fn

        remote_ops = MagicMock()
        remote_ops.get_server_stats.side_effect = _record(
            "get_server_stats", {"load_1m": "0.50", "cpu_pct": "12%"}
        )
        remote_ops.get_threat_intelligence.side_effect = _record(
            "get_threat_intelligence", {"active_bans_count": 3}
        )
        remote_ops.get_integrity_status.side_effect = _record(
            "get_integrity_status", {"watched_files_count": 10}
        )
        remote_ops.get_alert_config.side_effect = _record(
            "get_alert_config", {"alert_email": "ops@example.com"}
        )
        remote_ops.get_registered_users.side_effect = _record(
            "get_registered_users", []
        )
        remote_ops.auto_ban_offenders.return_value = (True, ["198.51.100.1"], "ok")
        remote_ops.ban_attacker_ip.return_value = (True, "ok")
        remote_ops.unban_attacker_ip.return_value = (True, "ok")
        return remote_ops, call_log

    def test_60_minute_virtual_clock_simulation_bounded_timers_and_calls(self):
        clock = VirtualClockHarness()
        remote_ops, call_log = self._build_recording_remote_ops(clock)
        app = _make_headless_gui(self.gui, clock, remote_ops)
        main_thread_id = threading.current_thread().ident

        polling_callbacks = {
            app._schedule_telemetry_polling,
            app._fetch_threat_intel_async,
        }

        patcher, join_all = _track_threads()
        max_pending_polling = 0
        with patcher:
            app._schedule_telemetry_polling()
            join_all()
            clock.drain_immediate()
            max_pending_polling = max(
                max_pending_polling, clock.pending_polling_count(polling_callbacks)
            )

            # Simulate 60 minutes = 3,600,000 ms
            horizon_ms = 60 * 60 * 1000
            while clock.step_next(horizon_ms):
                join_all()
                clock.drain_immediate()
                max_pending_polling = max(
                    max_pending_polling,
                    clock.pending_polling_count(polling_callbacks),
                )

        # 1. Pending polling timers remain bounded at <= 1 (baseline leaked to 241)
        self.assertLessEqual(max_pending_polling, 1)
        self.assertEqual(clock.pending_polling_count(polling_callbacks), 1)

        # 2. No delayed timer was ever scheduled from a background worker thread
        worker_delayed_timers = [
            entry
            for entry in clock.delayed_after_threads
            if entry[0] != main_thread_id
        ]
        self.assertEqual(
            worker_delayed_timers,
            [],
            f"Background worker scheduled delayed timer(s): {worker_delayed_timers}",
        )

        # 3. Minute-60 remote_ops calls <= 12 (4 telemetry + 2 threat-intel x 4)
        minute_60_calls = [
            name for (t, name) in call_log if 59 * 60 * 1000 <= t < 60 * 60 * 1000
        ]
        self.assertLessEqual(len(minute_60_calls), 12)
        self.assertEqual(minute_60_calls.count("get_server_stats"), 4)
        self.assertEqual(minute_60_calls.count("get_threat_intelligence"), 2)
        self.assertEqual(minute_60_calls.count("get_integrity_status"), 2)
        self.assertEqual(minute_60_calls.count("get_alert_config"), 2)
        self.assertEqual(minute_60_calls.count("get_registered_users"), 2)

    def test_manual_refreshes_and_ban_callbacks_add_zero_polling_timers(self):
        clock = VirtualClockHarness()
        remote_ops, _ = self._build_recording_remote_ops(clock)
        app = _make_headless_gui(self.gui, clock, remote_ops)

        polling_callbacks = {
            app._schedule_telemetry_polling,
            app._fetch_threat_intel_async,
        }

        patcher, join_all = _track_threads()
        with patcher, patch.object(
            self.gui.messagebox, "askyesno", return_value=True
        ), patch.object(self.gui.messagebox, "showinfo"), patch.object(
            self.gui.messagebox, "showerror"
        ):
            app._schedule_telemetry_polling()
            join_all()
            clock.drain_immediate()
            self.assertEqual(clock.pending_polling_count(polling_callbacks), 1)

            for i in range(10):
                app._on_check_now_clicked()
                join_all()
                clock.drain_immediate()

                app._fetch_threat_intel_async()
                join_all()
                clock.drain_immediate()

                app._on_autoban_clicked()
                join_all()
                clock.drain_immediate()

                app._on_ban_ip_clicked(f"203.0.113.{i + 1}")
                join_all()
                clock.drain_immediate()

                app._on_unban_ip_clicked(f"203.0.113.{i + 1}")
                join_all()
                clock.drain_immediate()

                # Pending polling timer count must stay constant at 1
                self.assertEqual(clock.pending_polling_count(polling_callbacks), 1)

    def test_in_flight_guards_skip_overlapping_and_resume_after_slow_worker(self):
        clock = VirtualClockHarness()
        remote_ops = MagicMock()

        started_events = {}
        release_events = {}
        counts = {}
        methods = [
            ("get_server_stats", "_fetch_telemetry_async", {"load_1m": "0.1"}),
            ("get_threat_intelligence", "_fetch_threat_intel_async", {"active_bans_count": 1}),
            ("get_integrity_status", "_fetch_integrity_data_async", {"watched_files_count": 5}),
            ("get_alert_config", "_fetch_alert_config_async", {"alert_email": "a@b.c"}),
            ("get_registered_users", "_fetch_registrations_async", []),
        ]

        for remote_name, _, retval in methods:
            started_events[remote_name] = threading.Event()
            release_events[remote_name] = threading.Event()
            counts[remote_name] = 0

            def _make_slow(rname=remote_name, rval=retval):
                def _slow():
                    counts[rname] += 1
                    started_events[rname].set()
                    release_events[rname].wait(timeout=5.0)
                    return rval

                return _slow

            getattr(remote_ops, remote_name).side_effect = _make_slow()

        app = _make_headless_gui(self.gui, clock, remote_ops)

        patcher, join_all = _track_threads()
        with patcher:
            # Start each worker once and wait until it is blocked in-flight
            app._fetch_telemetry_async()
            app._fetch_threat_intel_async()  # Also triggers integrity, alert_config, registrations
            for remote_name, _, _ in methods:
                self.assertTrue(
                    started_events[remote_name].wait(timeout=2.0),
                    f"{remote_name} did not start",
                )

            # Overlapping calls while workers are in flight must be skipped
            for _, fetch_method, _ in methods:
                getattr(app, fetch_method)()
                getattr(app, fetch_method)()

            for remote_name, _, _ in methods:
                self.assertEqual(
                    counts[remote_name],
                    1,
                    f"{remote_name} ran overlapping calls while in flight",
                )

            # Release all blocked workers and wait for them to finish
            for remote_name, _, _ in methods:
                release_events[remote_name].set()
            join_all()

            # Subsequent calls must now execute normally
            app._fetch_telemetry_async()
            app._fetch_threat_intel_async()
            join_all()

            for remote_name, _, _ in methods:
                self.assertEqual(
                    counts[remote_name],
                    2,
                    f"{remote_name} did not resume after worker exited",
                )

    def test_in_flight_guards_reset_in_finally_after_worker_exception(self):
        clock = VirtualClockHarness()
        remote_ops = MagicMock()

        remote_ops.get_server_stats.side_effect = [
            RuntimeError("ssh timeout"),
            {"load_1m": "0.2"},
        ]
        remote_ops.get_threat_intelligence.side_effect = [
            RuntimeError("ssh timeout"),
            {"active_bans_count": 2},
        ]
        remote_ops.get_integrity_status.side_effect = [
            RuntimeError("ssh timeout"),
            {"watched_files_count": 7},
        ]
        remote_ops.get_alert_config.side_effect = [
            RuntimeError("ssh timeout"),
            {"alert_email": "ops@example.com"},
        ]
        remote_ops.get_registered_users.side_effect = [
            RuntimeError("ssh timeout"),
            [{"username": "alice"}],
        ]

        app = _make_headless_gui(self.gui, clock, remote_ops)

        patcher, join_all = _track_threads()
        with patcher:
            # First invocation raises in every worker
            app._fetch_telemetry_async()
            app._fetch_threat_intel_async()
            join_all()

            # All guards must be released in finally blocks
            self.assertFalse(app._telemetry_in_flight)
            self.assertFalse(app._threat_intel_in_flight)
            self.assertFalse(app._integrity_in_flight)
            self.assertFalse(app._alert_config_in_flight)
            self.assertFalse(app._registrations_in_flight)

            # Second invocation must succeed and dispatch UI updates
            app._fetch_telemetry_async()
            app._fetch_threat_intel_async()
            join_all()
            clock.drain_immediate()

        app._apply_telemetry.assert_called_once_with({"load_1m": "0.2"})
        app._apply_threat_intel.assert_called_once_with({"active_bans_count": 2})
        app._apply_integrity_data.assert_called_once_with({"watched_files_count": 7})
        app._apply_alert_config.assert_called_once_with({"alert_email": "ops@example.com"})
        app._apply_registered_users.assert_called_once_with([{"username": "alice"}])

    def test_scheduler_cancels_prior_handle_and_destroy_cancels_all_timers(self):
        clock = VirtualClockHarness()
        remote_ops, _ = self._build_recording_remote_ops(clock)
        app = _make_headless_gui(self.gui, clock, remote_ops)

        patcher, join_all = _track_threads()
        with patcher:
            app._schedule_telemetry_polling()
            first_polling_handle = app._polling_after_id
            self.assertIsNotNone(first_polling_handle)

            # Re-invoking scheduler manually cancels prior handle before arming next
            app._schedule_telemetry_polling()
            second_polling_handle = app._polling_after_id
            self.assertNotEqual(first_polling_handle, second_polling_handle)
            self.assertIn(first_polling_handle, clock.cancelled_handles)

            app._update_countdown_label()
            countdown_handle = app._countdown_after_id
            self.assertIsNotNone(countdown_handle)
            join_all()
            clock.drain_immediate()

            # Destroy must cancel both tracked handles and stop future scheduling
            app.destroy()
            self.assertIn(second_polling_handle, clock.cancelled_handles)
            self.assertIn(countdown_handle, clock.cancelled_handles)
            self.assertEqual(clock.pending_count, 0)

            # Subsequent scheduler calls after destroy must be no-ops
            app._schedule_telemetry_polling()
            app._update_countdown_label()
            self.assertEqual(clock.pending_count, 0)

    def test_threat_intel_cache_and_header_telemetry_bans_preserved(self):
        clock = VirtualClockHarness()
        remote_ops, _ = self._build_recording_remote_ops(clock)
        app = _make_headless_gui(self.gui, clock, remote_ops)

        # Restore real _apply_telemetry to test header pill formatting with threat_intel_cache
        app._apply_telemetry = self.gui.ServerMonitorGUI._apply_telemetry.__get__(
            app, self.gui.ServerMonitorGUI
        )
        app.threat_intel_cache = {"active_bans_count": 14}
        app._apply_telemetry(
            {
                "load_1m": "0.42",
                "cpu_cores": "8",
                "cpu_pct": "15%",
                "ram_used": "4GB",
                "ram_total": "16GB",
                "ram_avail": "12GB",
                "ram_pct": "25%",
                "disk_used": "40GB",
                "disk_total": "200GB",
                "disk_avail": "160GB",
                "disk_pct": "20%",
            }
        )
        rendered_text = app.lbl_telemetry.configure.call_args.kwargs["text"]
        self.assertIn("🛡️ Bans: 14", rendered_text)


if __name__ == "__main__":
    unittest.main()
