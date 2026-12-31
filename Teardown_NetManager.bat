@echo off
setlocal
title Teardown NetManager

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [NetManager] Requesting Administrator permission to cleanly unload WinDivert driver if loaded...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\teardown.ps1"
echo.
echo Press any key to close this window...
pause >nul
endlocal
