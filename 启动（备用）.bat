@echo off
rem Fallback launcher: use this if the .vbs entry reports 800A0408 or is blocked by policy.
setlocal enabledelayedexpansion
set "SCRIPT=%~dp0bastion_login.py"
set "PYW=C:\Windows\pyw.exe"

if not exist "%SCRIPT%" (
    echo bastion_login.py not found: %SCRIPT%
    pause
    exit /b 1
)

if not exist "!PYW!" set "PYW="
if not defined PYW for /f "delims=" %%I in ('where pyw 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python*") do if not defined PYW if exist "%%D\pythonw.exe" set "PYW=%%D\pythonw.exe"
if not defined PYW for /f "delims=" %%I in ('where pythonw 2^>nul') do if not defined PYW set "PYW=%%I"

if not defined PYW (
    echo pythonw.exe not found. Install Python or add it to PATH.
    pause
    exit /b 1
)

start "" "!PYW!" "%SCRIPT%"
exit /b 0
