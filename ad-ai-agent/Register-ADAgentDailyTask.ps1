<#
.SYNOPSIS
    Registers a daily Windows Scheduled Task to run the Active Directory AI Agent Health Audit.

.DESCRIPTION
    Creates a scheduled task running daily at 08:00 AM (or user specified time) that executes:
    1. Get-ADLiveTelemetry.ps1 (Gathers live DCDiag, Repadmin, Event Logs).
    2. cli.py audit (Runs diagnostic rules against the baseline KB and live telemetry).
    3. Saves daily diagnostic report to .\reports\ADHealthReport_<Date>.txt.

.PARAMETER DailyTime
    Time of day to run the health audit. Defaults to "08:00AM".

.EXAMPLE
    .\Register-ADAgentDailyTask.ps1 -DailyTime "07:30AM"

.NOTES
    MAKES CHANGES: writes Run-DailyAudit.ps1 next to this script, creates the
    reports folder, and registers (or replaces) the scheduled task
    AD_AI_Agent_Daily_Health_Audit running as SYSTEM. Requires local
    administrator rights. Runs on Windows PowerShell 5.1 or PowerShell 7.x.

    Change log:
    2026-11-28
      - Bug fix: the generated Run-DailyAudit.ps1 used \$ to stop variable
        expansion. Backslash is not an escape character in PowerShell, so
        the generated file started with an invalid line
        ("\C:\...\ad-ai-agent = '...'"), Set-Location received "\C:\...",
        and the report date was fixed at registration time inside an extra
        "ADHealthReport_\" folder. The scheduled task therefore failed on
        every run. It now uses the backtick escape.
      - The scheduled task still runs powershell.exe, but falls back to
        pwsh.exe when Windows PowerShell 5.1 is not installed. The
        collector now runs in-process instead
        of through a second hard-coded powershell.exe, so the job keeps
        working once Windows PowerShell 5.1 (deprecated) is an optional
        feature.
      - Behaviour note: because the collector now runs in-process, a
        terminating error in the collector stops the wrapper, so the
        python audit step does not run with stale telemetry that day.
      - Added -WhatIf / -Confirm support for the file write and the task
        registration.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateNotNullOrEmpty()]
    [string]$DailyTime = "08:00AM"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$taskName = "AD_AI_Agent_Daily_Health_Audit"
$scriptDir = $PSScriptRoot
$reportsDir = Join-Path $scriptDir "reports"

if (-not (Test-Path $reportsDir)) {
    New-Item -ItemType Directory -Path $reportsDir -Force | Out-Null
}

# Backtick (`$) is the PowerShell escape that keeps a variable or subexpression
# literal inside this double-quoted here-string so it is evaluated when the
# task runs. Only $scriptDir is expanded now, at registration time.
# The collector runs in the same PowerShell process as this wrapper, so no
# second powershell.exe / pwsh.exe launch is needed.
$actionScript = @"
`$scriptDir = '$scriptDir'
Set-Location -LiteralPath `$scriptDir
& '.\collector\Get-ADLiveTelemetry.ps1' -OutputPath '.\my_ad_live_telemetry.json'
python.exe cli.py audit --kb '.\my_ad_knowledge_base.json' --telemetry '.\my_ad_live_telemetry.json' > ".\reports\ADHealthReport_`$(Get-Date -Format 'yyyyMMdd').txt"
"@

$cmdPath = Join-Path $scriptDir "Run-DailyAudit.ps1"
if ($PSCmdlet.ShouldProcess($cmdPath, 'Write daily audit wrapper script')) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($cmdPath, $actionScript, $utf8NoBom)
}

# Keep Windows PowerShell 5.1 while it is installed (unchanged behaviour);
# fall back to PowerShell 7 when 5.1 has been removed (it is deprecated and
# becomes an optional feature). A missing host is expected here, so these
# lookups deliberately return nothing rather than raising an error.
$winPsCommand = Get-Command -Name 'powershell.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$pwshCommand  = Get-Command -Name 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$taskExecutable = if ($winPsCommand) { 'powershell.exe' } elseif ($pwshCommand) { $pwshCommand.Source } else { 'powershell.exe' }
Write-Verbose "Scheduled task will run with $taskExecutable"

# Register Task
$action = New-ScheduledTaskAction -Execute $taskExecutable -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$cmdPath`""
$trigger = New-ScheduledTaskTrigger -Daily -At $DailyTime
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest

if ($PSCmdlet.ShouldProcess($taskName, "Register scheduled task (SYSTEM, daily at $DailyTime, $taskExecutable)")) {
    try {
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
        Write-Host "[+] Scheduled Task '$taskName' registered successfully to run daily at $DailyTime!" -ForegroundColor Green
    }
    catch {
        Write-Error "Failed to register scheduled task: $_"
    }
}
