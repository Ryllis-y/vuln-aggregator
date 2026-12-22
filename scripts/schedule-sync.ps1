#Requires -Version 5.1
<#
.SYNOPSIS
    Register a daily Windows scheduled task that runs scripts/sync.ps1.

.DESCRIPTION
    The task runs as the current user, only while that user is logged on, from
    the repository root.  StartWhenAvailable makes a missed run happen as soon
    as the machine is back, which is what the course means by "the scheduled
    sync runs on a device that can keep the SQLite file".

.PARAMETER TaskName
    Scheduled task name, default VulnAggregatorDailySync.

.PARAMETER At
    Local start time in HH:mm, default 03:30.

.PARAMETER Python
    Interpreter passed to sync.ps1.  Defaults to python on PATH.

.PARAMETER Database
    SQLite file passed to sync.ps1, relative to the repository root.

.PARAMETER Package
    PyPI packages passed to sync.ps1, repeatable.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/schedule-sync.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/schedule-sync.ps1 -At 07:00 -Python C:\Python312\python.exe -Package requests
#>
[CmdletBinding()]
param(
    [string]$TaskName = 'VulnAggregatorDailySync',
    [ValidatePattern('^(?:[01]\d|2[0-3]):[0-5]\d$')]
    [string]$At = '03:30',
    [string]$Python = $env:VULN_AGG_PYTHON,
    [string]$Database = 'vulnerabilities.sqlite3',
    [string[]]$Package = @('requests', 'urllib3'),
    [string[]]$Source = @('all'),
    [string]$Ecosystem = 'PyPI',
    [string]$LogFile = 'data/sync-runs.jsonl',
    [string]$ReportDir = 'data/reports',
    [ValidateRange(0, 10000)]
    [int]$NvdLimit = 25,
    [switch]$DryRun,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
# powershell -File passes "a,b" as one string; split it and hand sync.ps1 a
# single comma-joined value, because -File cannot bind a parameter twice.
$Package = @($Package | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$Source = @($Source | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $Package.Count -or -not $Source.Count) { throw 'Packages and sources are required.' }
$root = Split-Path -Parent $PSScriptRoot
$sync = Join-Path $root 'scripts\sync.ps1'
if (-not (Test-Path $sync)) { throw "Missing $sync" }

$interpreter = $Python
if (-not $interpreter) {
    $command = Get-Command python -ErrorAction SilentlyContinue
    if (-not $command) { throw 'No interpreter found. Pass -Python or set VULN_AGG_PYTHON.' }
    $interpreter = $command.Source
}

$arguments = @(
    '-NoProfile'
    '-ExecutionPolicy', 'Bypass'
    '-File', "`"$sync`""
    '-Python', "`"$interpreter`""
    '-Trigger', 'scheduled'
    '-Ecosystem', ('"' + $Ecosystem + '"')
    '-LogFile', ('"' + $LogFile + '"')
    '-ReportDir', ('"' + $ReportDir + '"')
    '-NvdLimit', "$NvdLimit"
    '-Source', ('"' + ($Source -join ',') + '"')
    '-Database', "`"$Database`""
)
if ($Package.Count -gt 0) { $arguments += @('-Package', "`"$($Package -join ',')`"") }

# Dry run is safe even in CI: no task is registered or executed.
if ($DryRun) {
    Write-Host "Task: $TaskName; daily at $At"
    Write-Host "Working directory: $root"
    Write-Host ('powershell.exe ' + ($arguments -join ' '))
    return
}
if ((Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) -and -not $Force) {
    throw "Task '$TaskName' exists; use -Force only to replace it deliberately."
}
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ($arguments -join ' ') -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force:$Force | Out-Null

Write-Host "Registered '$TaskName' at $At"
Write-Host "  working directory: $root"
Write-Host "  interpreter:       $interpreter"
Write-Host "  packages:          $($Package -join ', ')"
Write-Host ''
Write-Host "Run now:   Start-ScheduledTask -TaskName $TaskName"
Write-Host "Inspect:   Get-ScheduledTask -TaskName $TaskName | Get-ScheduledTaskInfo"
Write-Host "Remove:    Unregister-ScheduledTask -TaskName $TaskName -Confirm:`$false"
