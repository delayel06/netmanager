<#
.SYNOPSIS
    Imports a local .gguf model file into local Ollama so NetManager can pick it automatically.
.EXAMPLE
    .\scripts\import_gguf_to_ollama.ps1 -GgufPath "C:\Models\Huihui-Qwen3.5-9B-abliterated.Q4_K_M.gguf" -ModelName "qwen3.5-9b"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$GgufPath,
    [Parameter(Mandatory = $true)]
    [string]$ModelName
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $GgufPath)) {
    throw "GGUF file not found: $GgufPath"
}

$FullPath = (Resolve-Path $GgufPath).Path
$TempModelfile = Join-Path $env:TEMP ("Modelfile_netmanager_" + [guid]::NewGuid().ToString("N"))

try {
    Set-Content -Path $TempModelfile -Value "FROM `"$FullPath`"" -Encoding UTF8
    Write-Host "[NetManager] Registering '$ModelName' in local Ollama from $FullPath..." -ForegroundColor Cyan
    & ollama create $ModelName -f $TempModelfile
    Write-Host "[NetManager] Done! Refresh models inside NetManager -> Protection & AI to select '$ModelName'." -ForegroundColor Green
} finally {
    Remove-Item $TempModelfile -Force -ErrorAction SilentlyContinue
}
