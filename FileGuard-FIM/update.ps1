<#
.SYNOPSIS
    FileGuard FIM - Cross-Platform One-Command Updater (Windows 10/11)
.DESCRIPTION
    Thin PowerShell launcher that delegates all update, backup, migration,
    restart, and health-check logic to scripts\updater.py.
.EXAMPLE
    .\update.ps1
    .\update.ps1 -GitHub
    .\update.ps1 -GitHub -Branch main
    .\update.ps1 -CheckOnly
    .\update.ps1 -NoRestart
#>
[CmdletBinding()]
param(
    [ValidateSet("local", "github")]
    [string]$Mode = "local",
    [switch]$GitHub,
    [string]$Remote = "origin",
    [string]$Branch = "",
    [switch]$NoRestart,
    [switch]$ForceRestart,
    [switch]$CheckOnly,
    [double]$HealthTimeout = 25
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$UpdaterScript = Join-Path $ProjectRoot "scripts\updater.py"
if (-not (Test-Path $UpdaterScript)) {
    Write-Error "Shared updater engine not found at: $UpdaterScript"
    exit 1
}

# Prefer the existing project virtual environment (venv or .venv).
$PythonExe = $null
foreach ($candidate in @(
    (Join-Path $ProjectRoot "venv\Scripts\python.exe"),
    (Join-Path $ProjectRoot ".venv\Scripts\python.exe")
)) {
    if (Test-Path $candidate) {
        $PythonExe = $candidate
        break
    }
}

if (-not $PythonExe) {
    Write-Error "Existing Python virtual environment not found in '$ProjectRoot'. Run .\scripts\install_windows.ps1 first."
    exit 1
}

$UpdaterArgs = @($UpdaterScript)
if ($GitHub) {
    $UpdaterArgs += "--github"
} else {
    $UpdaterArgs += @("--mode", $Mode)
}
if ($Remote) {
    $UpdaterArgs += @("--remote", $Remote)
}
if ($Branch) {
    $UpdaterArgs += @("--branch", $Branch)
}
if ($NoRestart) {
    $UpdaterArgs += "--no-restart"
}
if ($ForceRestart) {
    $UpdaterArgs += "--force-restart"
}
if ($CheckOnly) {
    $UpdaterArgs += "--check-only"
}
if ($HealthTimeout -gt 0) {
    $UpdaterArgs += @("--health-timeout", "$HealthTimeout")
}

& $PythonExe @UpdaterArgs
exit $LASTEXITCODE
