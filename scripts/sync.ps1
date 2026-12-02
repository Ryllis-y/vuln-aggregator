#Requires -Version 5.1
<#
.SYNOPSIS
    Run one live sync and export the scored report (member C delivery entry).

.DESCRIPTION
    Sets PYTHONPATH for the src layout, runs the CLI sync against the five
    sources, then exports report.json.  Exit code follows the sync result:
    0 all good, 1 partial failure, 2 nothing succeeded or arguments are wrong.

.PARAMETER Python
    Interpreter to use.  Defaults to $env:VULN_AGG_PYTHON, then python on
    PATH.  A Microsoft Store alias is not a real interpreter.

.PARAMETER Database
    SQLite path, relative to the repository root.

.PARAMETER Package
    PyPI package to track, repeatable.

.PARAMETER Source
    Source to sync, repeatable; defaults to all five.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/sync.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/sync.ps1 -Package requests -Package urllib3 -Python C:\Python312\python.exe
#>
[CmdletBinding()]
param(
    [string]$Python = $env:VULN_AGG_PYTHON,
    [string]$Database = 'vulnerabilities.sqlite3',
    [string[]]$Package = @('requests', 'urllib3'),
    [string[]]$Source = @('all')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$interpreter = $Python
if (-not $interpreter) {
    $command = Get-Command python -ErrorAction SilentlyContinue
    if ($command) { $interpreter = $command.Source }
}
if (-not $interpreter) {
    throw 'No interpreter found. Pass -Python or set VULN_AGG_PYTHON.'
}

$env:PYTHONPATH = Join-Path $root 'src'
Push-Location $root
try {
    $arguments = @('-m', 'vuln_aggregator', 'sync', '--db', $Database)
    foreach ($name in $Package) { $arguments += @('--package', $name) }
    foreach ($name in $Source) { $arguments += @('--source', $name) }

    Write-Host "== sync: $Database (packages: $($Package -join ', ')) =="
    & $interpreter @arguments
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Error "sync failed with exit code $code" -ErrorAction Continue
        exit $code
    }

    Write-Host '== export: report.json =='
    & $interpreter -m vuln_aggregator export --db $Database --output report.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
}
