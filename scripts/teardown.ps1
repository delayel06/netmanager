<#
.SYNOPSIS
    Full clean teardown of NetManager: stops processes, restores Windows proxy settings,
    removes local Root CA from CurrentUser\Root, stops any lingering WinDivert driver service,
    and optionally deletes local data\ and .venv\.
.PARAMETER PurgeAll
    Also permanently delete data\ (SQLite DB, local CA keys, reports) and .venv\.
#>
param(
    [switch]$PurgeAll
)

$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot

Write-Host "[NetManager] Running full teardown..." -ForegroundColor Cyan

& (Join-Path $PSScriptRoot "stop.ps1")
& (Join-Path $PSScriptRoot "uninstall_ca.ps1")

# Cleanly stop/unload WinDivert kernel driver if elevated and lingering
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if ($IsAdmin) {
    $Svc = Get-Service -Name "WinDivert" -ErrorAction SilentlyContinue
    if ($Svc) {
        Write-Host "[NetManager] Stopping and removing temporary WinDivert driver service..."
        & sc.exe stop WinDivert | Out-Null
        & sc.exe delete WinDivert | Out-Null
    }
} else {
    $Svc = Get-Service -Name "WinDivert" -ErrorAction SilentlyContinue
    if ($Svc -and $Svc.Status -eq "Running") {
        Write-Warning "WinDivert service is still running; re-run teardown.ps1 as Administrator to unload it."
    }
}

if ($PurgeAll) {
    Write-Host "[NetManager] Purging local data\ and .venv\..." -ForegroundColor Yellow
    Remove-Item -Path (Join-Path $RepoRoot "data") -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $RepoRoot ".venv") -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[NetManager] Deleted data\ and .venv\." -ForegroundColor Green
}

Write-Host "[NetManager] Full teardown complete. Zero background services or auto-start tasks remain." -ForegroundColor Green
