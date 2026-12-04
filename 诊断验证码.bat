@echo off
rem TOTP config diagnosis launcher. ASCII only, CRLF line endings required.
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
cd /d "%~dp0"
set "PYEXE="
where py >nul 2>nul && set "PYEXE=py"
if not defined PYEXE where python >nul 2>nul && set "PYEXE=python"
if not defined PYEXE (
    echo Python not found. Install Python 3 or add it to PATH.
    pause
    exit /b 1
)
%PYEXE% diagnose.py
