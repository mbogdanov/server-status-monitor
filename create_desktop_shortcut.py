"""
Creates a desktop shortcut for Server Status Monitor on the Windows Desktop.
Configures the shortcut to launch with pythonw.exe (no console popup) and the custom app icon.
"""

import os
import subprocess
import sys


def create_shortcut():
    desktop = os.path.join(os.path.expanduser("~"), "Desktop")
    shortcut_path = os.path.join(desktop, "Server Status Monitor.lnk")

    project_dir = os.path.dirname(os.path.abspath(__file__))
    app_py = os.path.join(project_dir, "desktop_app.py")
    icon_file = os.path.join(project_dir, "app_icon.ico")

    python_dir = os.path.dirname(sys.executable)
    pythonw = os.path.join(python_dir, "pythonw.exe")
    if not os.path.exists(pythonw):
        pythonw = sys.executable

    ps_script = f"""
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut('{shortcut_path}')
$Shortcut.TargetPath = '{pythonw}'
$Shortcut.Arguments = '"{app_py}"'
$Shortcut.WorkingDirectory = '{project_dir}'
$Shortcut.IconLocation = '{icon_file}, 0'
$Shortcut.Description = 'Linux VPS Real-Time Server Status Monitor'
$Shortcut.Save()
"""

    temp_ps = os.path.join(project_dir, "_temp_shortcut.ps1")
    with open(temp_ps, "w", encoding="utf-8") as f:
        f.write(ps_script)

    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", temp_ps],
            check=True,
            capture_output=True,
        )
        print(f"Created shortcut at: {shortcut_path}")
    finally:
        if os.path.exists(temp_ps):
            os.remove(temp_ps)

    return shortcut_path


if __name__ == "__main__":
    create_shortcut()
