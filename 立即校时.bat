@echo off
rem Calibrate system clock once via NTP. No administrator rights required.
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
py sync_time.py
echo.
pause
