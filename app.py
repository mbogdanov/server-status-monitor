"""
Main Application Entry Point for Server Status Monitor.
Orchestrates the CustomTkinter GUI, background monitoring engine, and Windows System Tray.
"""

import os
import sys
import threading
import winreg

from config import ConfigManager
from gui import ServerMonitorGUI
from monitor_engine import MonitorEngine
from notifier import Notifier
from tray_manager import TrayManager

REG_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
REG_APP_NAME = "ServerStatusMonitor"


def toggle_windows_autostart(enable: bool):
    """Adds or removes the monitor from Windows Startup registry."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            REG_RUN_KEY,
            0,
            winreg.KEY_SET_VALUE | winreg.KEY_READ,
        )
        if enable:
            pythonw = os.path.join(
                os.path.dirname(sys.executable), "pythonw.exe"
            )
            if not os.path.exists(pythonw):
                pythonw = sys.executable
            app_script = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "app.py")
            )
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


def main():
    # Parse CLI flags
    start_minimized = (
        "--minimized" in sys.argv or "-m" in sys.argv
    )

    # 1. Config
    config_mgr = ConfigManager()
    if config_mgr.get("start_with_windows", False):
        toggle_windows_autostart(True)

    # 2. Tray Manager placeholder (to be resolved)
    tray_mgr_ref = [None]

    # 3. Notifier
    notifier = Notifier(
        config_mgr,
        tray_getter=lambda: tray_mgr_ref[0].get_icon()
        if tray_mgr_ref[0]
        else None,
    )

    # 4. Remote Operations
    from remote_ops import RemoteOps
    remote_ops = RemoteOps()

    # 5. Monitor Engine
    engine = MonitorEngine(config_mgr, notifier)

    # 6. Application Callbacks for Tray
    gui_ref = [None]

    def _show_window():
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].show_window)

    def _show_logs():
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].show_incidents_tab)

    def _show_threats():
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].show_threats_tab)

    def _check_now():
        engine.trigger_check_now()

    def _request_reboot():
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].prompt_server_reboot)

    def _restart_web():
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].prompt_restart_web)

    def _restart_db():
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].prompt_restart_db)

    def _exit_app():
        print("Exiting Server Status Monitor...")
        engine.stop()
        if tray_mgr_ref[0]:
            tray_mgr_ref[0].stop()
        if gui_ref[0]:
            gui_ref[0].after(0, gui_ref[0].destroy)

    callbacks = {
        "show_window": _show_window,
        "show_logs": _show_logs,
        "show_threats": _show_threats,
        "check_now": _check_now,
        "request_reboot": _request_reboot,
        "restart_web": _restart_web,
        "restart_db": _restart_db,
        "exit_app": _exit_app,
        "toggle_autostart": toggle_windows_autostart,
    }

    # 7. Initialize Tray
    tray_mgr = TrayManager(config_mgr, callbacks)
    tray_mgr_ref[0] = tray_mgr
    tray_mgr.start()

    # Connect engine update to tray
    def _on_engine_update_for_tray(payload):
        status = payload.get("overall_status", "unknown")
        down_count = payload.get("down_count", 0)
        total_count = payload.get("total_monitors", 0)
        tray_mgr.update_status(status, down_count, total_count)

    engine.add_update_listener(_on_engine_update_for_tray)

    # 8. Start Engine
    engine.start()

    # 9. Start GUI
    gui = ServerMonitorGUI(
        config_mgr,
        engine,
        notifier,
        remote_ops=remote_ops,
        on_exit_callback=_exit_app,
        on_toggle_autostart=toggle_windows_autostart,
    )
    gui_ref[0] = gui

    if start_minimized or config_mgr.get("start_minimized", False):
        gui.withdraw()

    # Mainloop
    try:
        gui.mainloop()
    except KeyboardInterrupt:
        _exit_app()


if __name__ == "__main__":
    main()
