<#
.SYNOPSIS
    Opt-in script: Generates NetManager's machine-local Root CA inside data\ca\
    and installs it into the current user's Windows Trusted Root store (CurrentUser\Root).
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    throw "Virtual environment not found. Run .\scripts\setup.ps1 -WithDeep first."
}

$CaDir = Join-Path $RepoRoot "data\ca"
Write-Host "[NetManager] Ensuring machine-local Root CA exists in $CaDir..." -ForegroundColor Cyan

$GenOutput = & $VenvPy -c "from pathlib import Path; from netmanager.inspector.ca_manager import CAManager; ok, msg = CAManager(Path(r'$CaDir')).ensure_ca_generated(); print(msg); raise SystemExit(0 if ok else 1)"
Write-Host $GenOutput

$CertFile = Join-Path $CaDir "mitmproxy-ca-cert.cer"
if (-not (Test-Path $CertFile)) {
    $CertFile = Join-Path $CaDir "mitmproxy-ca-cert.pem"
}
if (-not (Test-Path $CertFile)) {
    throw "CA certificate file not found in $CaDir."
}

Write-Host "[NetManager] Installing local Root CA into CurrentUser\Root (Windows will prompt for confirmation)..." -ForegroundColor Yellow
& certutil -user -addstore Root $CertFile

$Thumb = & $VenvPy -c "from pathlib import Path; from netmanager.inspector.ca_manager import CAManager; print(CAManager(Path(r'$CaDir')).get_cert_sha1_thumbprint() or '')"
Write-Host "[NetManager] Local Root CA installed. SHA-1 Thumbprint: $Thumb" -ForegroundColor Green
Write-Host "[NetManager] To remove it anytime, run: .\scripts\uninstall_ca.ps1"
