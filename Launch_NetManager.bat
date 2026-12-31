@echo off
setlocal
title NetManager Launcher

:: Check Administrator rights (required for WinDivert Passive Mode)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [NetManager] Requesting Administrator permission for passive traffic capture...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [NetManager] First-time setup: creating local Python environment...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup.ps1"
    if %errorlevel% neq 0 (
        echo.
        echo [NetManager] Setup failed. See the error above.
        pause
        exit /b 1
    )
)

echo [NetManager] Starting local dashboard on http://127.0.0.1:8765 ...
echo [NetManager] Keep this window open while monitoring. Close it or press Ctrl+C to stop cleanly.
echo.
".venv\Scripts\python.exe" -m netmanager --port 8765 --mitm-port 8899 --capture-mode auto

if %errorlevel% neq 0 (
    echo.
    echo [NetManager] Exited with code %errorlevel%.
    pause
)
endlocal
