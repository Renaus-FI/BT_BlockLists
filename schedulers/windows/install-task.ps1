<#
.SYNOPSIS
    Install or remove the Windows Task Scheduler job for bt-blocklist-sync.
.DESCRIPTION
    Creates a user-level Scheduled Task running bt-blocklist-sync at logon and on a
    configurable repeating interval (default: every 6 hours) without requiring admin rights.
#>
param(
    [string]$PythonExe = "python",
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [int]$IntervalHours = 6,
    [string]$TaskName = "BTBlocklistSync",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed Windows Scheduled Task '$TaskName'."
    } else {
        Write-Host "Windows Scheduled Task '$TaskName' does not exist."
    }
    exit 0
}

$CliEntry = Join-Path $RepoRoot "bin\bt-blocklist-sync"
if (-not (Test-Path $CliEntry)) {
    throw "Could not find bt-blocklist-sync entrypoint at $CliEntry"
}

$Action = New-ScheduledTaskAction `
    -Execute $PythonExe `
    -Argument "`"$CliEntry`"" `
    -WorkingDirectory $RepoRoot

$TriggerLogon = New-ScheduledTaskTrigger -AtLogOn
$TriggerPeriodic = New-ScheduledTaskTrigger `
    -Once `
    -At (Get-Date).AddMinutes(3) `
    -RepetitionInterval (New-TimeSpan -Hours $IntervalHours)

$Settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Description "Periodically sync and apply BitTorrent IP blocklists and trackers" `
    -Action $Action `
    -Trigger @($TriggerLogon, $TriggerPeriodic) `
    -Settings $Settings `
    -Force | Out-Null

Write-Host "Registered Windows Scheduled Task '$TaskName' (every $IntervalHours hour(s) + at logon)."
Write-Host "Inspect status via: schtasks /Query /TN $TaskName /FO LIST /V"
