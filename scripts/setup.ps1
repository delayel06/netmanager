<#
.SYNOPSIS
    Sets up NetManager locally inside an isolated Python virtual environment.
.PARAMETER WithDeep
    Also install optional Phase 2 Deep Inspection dependency (mitmproxy).
#>
param(
    [switch]$WithDeep
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "[NetManager] Setting up local environment in $RepoRoot" -ForegroundColor Cyan

# Pick Python 3.11+ (prefer default python, fallback to py launcher)
$PyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    $PyCmd = "py"
    $PyArgs = @("-3")
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $PyCmd = "python"
    $PyArgs = @()
} else {
    throw "Python 3.11+ not found in PATH."
}

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "[NetManager] Creating .venv..."
    & $PyCmd @PyArgs -m venv .venv
}

$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
Write-Host "[NetManager] Upgrading pip and installing core dependencies..."
& $VenvPy -m pip install --upgrade pip
& $VenvPy -m pip install -r requirements.txt

if ($WithDeep) {
    Write-Host "[NetManager] Installing optional Deep Inspection dependency (mitmproxy)..."
    & $VenvPy -m pip install -r requirements-deep.txt
}

# Create runtime data directory with user-only NTFS ACL
$DataDir = Join-Path $RepoRoot "data"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
try {
    $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls $DataDir /inheritance:r /grant:r "${CurrentUser}:(OI)(CI)F" /grant:r "SYSTEM:(OI)(CI)F" | Out-Null
    Write-Host "[NetManager] Restricted ACL on $DataDir to $CurrentUser and SYSTEM." -ForegroundColor Green
} catch {
    Write-Warning "Could not tighten ACL on $DataDir : $_"
}

Write-Host "[NetManager] Setup complete. Run .\scripts\start.ps1 to launch." -ForegroundColor Green
