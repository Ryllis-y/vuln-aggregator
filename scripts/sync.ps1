#Requires -Version 5.1
<#
.SYNOPSIS
    Run one live sync and export the scored report (member C delivery entry).

.DESCRIPTION
    Sets PYTHONPATH for the src layout, runs the CLI sync against the five
    sources, then exports one JSON report per tracked package and appends a JSONL log.  Exit code follows the CLI contract:
    0 all good, 1 a source failed or is unavailable, 2 bad CLI arguments.

.PARAMETER Python
    Interpreter to use.  Defaults to $env:VULN_AGG_PYTHON, then python on
    PATH.  A Microsoft Store alias is not a real interpreter.

.PARAMETER Database
    SQLite path, relative to the repository root.

.PARAMETER Package
    Packages to track (comma-separated with -File).

.PARAMETER Source
    Source to sync, repeatable; defaults to all five.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/sync.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/sync.ps1 -Package requests,urllib3 -Python C:\Python312\python.exe
#>
[CmdletBinding()]
param(
    [string]$Python = $env:VULN_AGG_PYTHON,
    [string]$Database = 'vulnerabilities.sqlite3',
    [string[]]$Package = @('requests', 'urllib3'),
    [string[]]$Source = @('all'),
    [string]$Ecosystem = 'PyPI',
    [string]$LogFile = 'data/sync-runs.jsonl',
    [string]$ReportDir = 'data/reports',
    [ValidateRange(0, 10000)]
    [int]$NvdLimit = 25,
    [ValidateSet('manual', 'scheduled')]
    [string]$Trigger = 'manual'
)

$ErrorActionPreference = 'Stop'
# powershell -File passes "a,b" as one string, while direct calls pass an
# array; normalize both so repeated packages keep working.
$Package = @($Package | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$Source = @($Source | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$root = Split-Path -Parent $PSScriptRoot
$interpreter = $Python
if (-not $interpreter) {
    $command = Get-Command python -ErrorAction SilentlyContinue
    if ($command) { $interpreter = $command.Source }
}
if (-not $interpreter) {
    throw 'No interpreter found. Pass -Python or set VULN_AGG_PYTHON.'
}

$oldPath = $env:PYTHONPATH
$env:PYTHONPATH = Join-Path $root 'src'
Push-Location $root
try {
    $arguments = @('-m', 'vuln_aggregator', 'daily', '--db', $Database,
                   '--ecosystem', $Ecosystem, '--log-file', $LogFile,
                   '--report-dir', $ReportDir, '--nvd-limit', "$NvdLimit", '--trigger', $Trigger)
    foreach ($name in $Package) { $arguments += @('--package', $name) }
    foreach ($name in $Source) { $arguments += @('--source', $name) }

    Write-Host "== sync: $Database (packages: $($Package -join ', ')) =="
    & $interpreter @arguments
    exit $LASTEXITCODE
}
finally {
    Pop-Location
    $env:PYTHONPATH = $oldPath
}
