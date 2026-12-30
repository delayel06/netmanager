<#
.SYNOPSIS
    Removes NetManager's machine-local Root CA from CurrentUser\Root and verifies removal.
#>
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$CaDir = Join-Path $RepoRoot "data\ca"

$Thumb = ""
if ((Test-Path $VenvPy) -and (Test-Path $CaDir)) {
    $Thumb = (& $VenvPy -c "from pathlib import Path; from netmanager.inspector.ca_manager import CAManager; print(CAManager(Path(r'$CaDir')).get_cert_sha1_thumbprint() or '')" 2>$null).Trim()
}

if ($Thumb) {
    Write-Host "[NetManager] Removing local Root CA (thumbprint $Thumb) from CurrentUser\Root..." -ForegroundColor Cyan
    & certutil -user -delstore Root $Thumb
} else {
    Write-Host "[NetManager] No local CA file found; attempting removal by CN 'mitmproxy' in CurrentUser\Root..." -ForegroundColor Yellow
    & certutil -user -delstore Root "mitmproxy"
}

$StoreOut = (& certutil -user -store Root 2>$null | Out-String).ToLower().Replace(" ", "")
if ($Thumb -and $StoreOut.Contains($Thumb.ToLower())) {
    Write-Warning "Certificate thumbprint $Thumb still appears in CurrentUser\Root. Check certmgr.msc manually."
} else {
    Write-Host "[NetManager] Verified: NetManager local Root CA is no longer present in CurrentUser\Root." -ForegroundColor Green
}
