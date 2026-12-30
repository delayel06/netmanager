<#
.SYNOPSIS
    Starts NetManager strictly on 127.0.0.1 and opens the authenticated dashboard.
.PARAMETER Port
    Loopback port for the dashboard and API (default: 8765).
.PARAMETER MitmPort
    Loopback port for opt-in Deep Inspection mitmdump (default: 8899).
.PARAMETER CaptureMode
    auto (default: WinDivert if admin else psutil fallback), windivert, psutil, or none.
.PARAMETER NoBrowser
    Do not automatically open the dashboard URL in your default browser.
#>
param(
    [int]$Port = 8765,
    [int]$MitmPort = 8899,
    [ValidateSet("auto", "windivert", "psutil", "none")]
    [string]$CaptureMode = "auto",
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    throw "Virtual environment not found. Run .\scripts\setup.ps1 first."
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $IsAdmin -and ($CaptureMode -eq "auto" -or $CaptureMode -eq "windivert")) {
    Write-Warning "Not running as Administrator: WinDivert Passive Mode requires elevation."
    if ($CaptureMode -eq "auto") {
        Write-Warning "Continuing in degraded psutil fallback mode. For full WinDivert DNS/SNI/byte capture, run PowerShell as Administrator."
    }
}

$ArgsList = @("-m", "netmanager", "--port", "$Port", "--mitm-port", "$MitmPort", "--capture-mode", $CaptureMode)
if ($NoBrowser) {
    $ArgsList += "--no-browser"
}

& $VenvPy @ArgsList
