@echo off
rem Switch Windows time source to public NTP (Beijing time). ASCII only.
rem Self-elevates: a UAC prompt will appear.
chcp 65001 >nul
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo Requesting administrator privileges, please confirm the UAC prompt...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set PYTHONIOENCODING=utf-8
py set_time_source.py --apply
echo.
pause
