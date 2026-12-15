@echo off
cd /d "%~dp0"
title Network Monitoring System

where python >nul 2>nul
if errorlevel 1 (
    echo [!] Python not found. Install Python 3.9+ from https://www.python.org/downloads/
    echo     and tick "Add python.exe to PATH" during setup.
    pause
    exit /b 1
)

if not exist ".installed" (
    echo [*] First run: installing dependencies...
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [!] Dependency install failed.
        pause
        exit /b 1
    )
    echo done> .installed
)

echo [*] Starting Bjorn...
python bjorn.py
pause
