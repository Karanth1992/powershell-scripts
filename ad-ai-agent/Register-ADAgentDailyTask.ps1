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
#>

[CmdletBinding()]
param(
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

$actionScript = @"
\$scriptDir = '$scriptDir'
Set-Location \$scriptDir
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\collector\Get-ADLiveTelemetry.ps1" -OutputPath ".\my_ad_live_telemetry.json"
python.exe cli.py audit --kb ".\my_ad_knowledge_base.json" --telemetry ".\my_ad_live_telemetry.json" > ".\reports\ADHealthReport_\$(Get-Date -Format 'yyyyMMdd').txt"
"@

$cmdPath = Join-Path $scriptDir "Run-DailyAudit.ps1"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($cmdPath, $actionScript, $utf8NoBom)

# Register Task
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$cmdPath`""
$trigger = New-ScheduledTaskTrigger -Daily -At $DailyTime
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest

try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    Write-Host "[+] Scheduled Task '$taskName' registered successfully to run daily at $DailyTime!" -ForegroundColor Green
}
catch {
    Write-Error "Failed to register scheduled task: $_"
}
