<#
.SYNOPSIS
    Cleanly stops NetManager, terminates any child mitmdump, restores Windows proxy settings,
    and removes ephemeral runtime token files.
#>
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$RuntimeDir = Join-Path $RepoRoot "data\runtime"
$PidFile = Join-Path $RuntimeDir "netmanager.pid"
$TokenFile = Join-Path $RuntimeDir "session.token"
$ProxyBackup = Join-Path $RuntimeDir "proxy_backup.json"

Write-Host "[NetManager] Stopping running processes..." -ForegroundColor Cyan

if (Test-Path $PidFile) {
    $TargetPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
    if ($TargetPid -match "^\d+$") {
        Stop-Process -Id ([int]$TargetPid) -Force -ErrorAction SilentlyContinue
        Write-Host "[NetManager] Stopped NetManager PID $TargetPid."
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
}

# Stop any lingering mitmdump spawned from this repo's .venv
$VenvPrefix = (Join-Path $RepoRoot ".venv").ToLower()
Get-CimInstance Win32_Process -Filter "Name='mitmdump.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.ExecutablePath -and $_.ExecutablePath.ToLower().StartsWith($VenvPrefix)) {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "[NetManager] Stopped mitmdump PID $($_.ProcessId)."
    }
}

# Restore Windows WinINET proxy if a backup exists
if (Test-Path $ProxyBackup) {
    try {
        $Saved = Get-Content $ProxyBackup -Raw | ConvertFrom-Json
        $RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        Set-ItemProperty -Path $RegPath -Name "ProxyEnable" -Value ([int]$Saved.ProxyEnable)
        Set-ItemProperty -Path $RegPath -Name "ProxyServer" -Value ([string]$Saved.ProxyServer)
        Set-ItemProperty -Path $RegPath -Name "ProxyOverride" -Value ([string]$Saved.ProxyOverride)
        Remove-Item $ProxyBackup -Force -ErrorAction SilentlyContinue
        Write-Host "[NetManager] Restored previous Windows WinINET proxy settings." -ForegroundColor Green
    } catch {
        Write-Warning "Failed to restore proxy from backup: $_"
    }
}

if (Test-Path $TokenFile) {
    Remove-Item $TokenFile -Force -ErrorAction SilentlyContinue
}

Write-Host "[NetManager] Stop complete." -ForegroundColor Green
