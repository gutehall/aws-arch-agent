<#
.SYNOPSIS
Tune a local Ollama server on Windows for aws-arch-agent and pull a long-context code model.

.DESCRIPTION
1. Picks a model and OLLAMA_NUM_PARALLEL for this machine's RAM (docs/REFERENCE.md,
   "Recommended models and Ollama tuning"), unless -Model / -Parallel say otherwise.
2. Sets the server settings as user environment variables: OLLAMA_FLASH_ATTENTION=1,
   OLLAMA_KV_CACHE_TYPE=q8_0, OLLAMA_KEEP_ALIVE=10m, OLLAMA_MAX_LOADED_MODELS=1,
   OLLAMA_NUM_PARALLEL; and OLLAMA_CONCURRENCY to match, for aws-arch-agent.
3. Restarts the Ollama app so it reads them.
4. Pulls the model and checks it with `ollama show`.
5. With -RemoveOld, removes llama3:8b (8k context: too short for the rule catalog).

-WhatIf prints what would change instead of changing it. Run it again any time.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\setup-ollama.ps1 -RemoveOld
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Model = "",
    [ValidateRange(1, 99)][int]$Parallel = 0,
    [switch]$RemoveOld,
    [switch]$NoPull
)
$ErrorActionPreference = "Stop"
$OldModel = "llama3:8b"
$OllamaUrl = if ($env:OLLAMA_HOST) { $env:OLLAMA_HOST } else { "http://localhost:11434" }
if ($OllamaUrl -notmatch '^https?://') { $OllamaUrl = "http://$OllamaUrl" }

if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    throw "ollama is not on PATH. Install it from https://ollama.com/download, then run this again."
}

# RAM tiers from docs/REFERENCE.md. Just under a tier lands in the tier below, the safe side.
$ramGb = [math]::Floor((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
if ($ramGb -ge 48) { $tierModel = "qwen2.5-coder:32b"; $tierParallel = 2 }
elseif ($ramGb -ge 24) { $tierModel = "qwen2.5-coder:14b"; $tierParallel = 2 }
else { $tierModel = "qwen2.5-coder:7b"; $tierParallel = 1 }
if (-not $Model) { $Model = $tierModel }
if ($Parallel -eq 0) { $Parallel = $tierParallel }
Write-Host "==> RAM: $ramGb GB -> model $Model, OLLAMA_NUM_PARALLEL=$Parallel"

$settings = [ordered]@{
    OLLAMA_FLASH_ATTENTION   = "1"
    OLLAMA_KV_CACHE_TYPE     = "q8_0"
    OLLAMA_KEEP_ALIVE        = "10m"
    OLLAMA_MAX_LOADED_MODELS = "1"
    OLLAMA_NUM_PARALLEL      = "$Parallel"
    OLLAMA_CONCURRENCY       = "$Parallel"  # read by aws-arch-agent, not by Ollama
}
foreach ($name in $settings.Keys) {
    if ($PSCmdlet.ShouldProcess("user environment", "set $name=$($settings[$name])")) {
        [Environment]::SetEnvironmentVariable($name, $settings[$name], "User")
        Set-Item -Path "Env:$name" -Value $settings[$name]
    }
}

if ($PSCmdlet.ShouldProcess("Ollama", "restart")) {
    Write-Host "==> Restarting Ollama"
    Get-Process -Name "ollama app", "ollama" -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 2
    $app = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe"
    if (Test-Path $app) { Start-Process $app } else { Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden }
    $up = $false
    foreach ($i in 1..30) {
        try { Invoke-RestMethod "$OllamaUrl/api/tags" -TimeoutSec 2 | Out-Null; $up = $true; break } catch { Start-Sleep -Seconds 1 }
    }
    if (-not $up) { throw "Ollama did not answer on $OllamaUrl within 30 s. Start it, then run this again." }
}

if (-not $NoPull -and $PSCmdlet.ShouldProcess($Model, "ollama pull")) {
    Write-Host "==> Pulling $Model"
    ollama pull $Model
    if ($LASTEXITCODE -ne 0) { throw "ollama pull $Model failed" }
    Write-Host "==> Checking $Model"
    ollama show $Model
}

if ($RemoveOld -and $Model -ne $OldModel) {
    $installed = (ollama list) | Select-Object -Skip 1 | ForEach-Object { ($_ -split '\s+')[0] }
    if ($installed -contains $OldModel -and $PSCmdlet.ShouldProcess($OldModel, "ollama rm")) {
        Write-Host "==> Removing $OldModel"
        ollama rm $OldModel
    }
}

Write-Host ""
Write-Host "==> Done. OLLAMA_CONCURRENCY=$Parallel is set for aws-arch-agent; open a new terminal to pick it up."
if ($env:OLLAMA_MODEL -eq $OldModel) {
    Write-Warning "OLLAMA_MODEL=$OldModel is set and always wins: change it to $Model or remove it."
}
