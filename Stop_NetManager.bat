@echo off
setlocal
title Stop NetManager
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop.ps1"
echo.
timeout /t 4 >nul
endlocal
