@echo off
title Server Status Monitor
cd /d "%~dp0"
echo Starting Server Status Monitor (WebView2 GPU-Accelerated)...
python desktop_app.py
pause
