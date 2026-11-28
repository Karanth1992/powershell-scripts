<#
.SYNOPSIS
    Gathers live Active Directory health indicators, DCDiag check results, Repadmin summaries,
    and Directory Services/Security event log warnings.

.DESCRIPTION
    Phase 2 (Live Monitoring Telemetry) of the AI-Powered Active Directory Monitoring Agent (`ad-ai-agent`).
    Parses DC health indicators into `ad_live_telemetry.json` for consumption by the AI diagnostic engine.

.PARAMETER Server
    Domain Controller to query. Defaults to local DC or current domain controller.

.PARAMETER OutputPath
    Path where the live telemetry JSON snapshot is written.
    Defaults to .\ad_live_telemetry.json.

.EXAMPLE
    .\Get-ADLiveTelemetry.ps1 -OutputPath "C:\Temp\ad_live_telemetry.json"
#>

[CmdletBinding()]
param(
    [string]$Server,

    [string]$OutputPath = '.\ad_live_telemetry.json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

Write-Host "[+] Initializing AD Live Telemetry Collector..." -ForegroundColor Cyan

$collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

# 1. Repadmin Replication Summary
Write-Host "    [1/3] Collecting Replication Telemetry (Repadmin)..." -ForegroundColor Yellow
$repadminSummary = @()
try {
    $repOut = repadmin /replsummary * /string_binding 2>&1
    foreach ($line in $repOut) {
        if ($line -match '^\s*([A-Za-z0-9_-]+)\s+(\d+)\s+/\s+(\d+)\s+(\d+)\s+(.*)$') {
            $repadminSummary += [ordered]@{
                target_dc      = $Matches[1]
                total_links    = [int]$Matches[3]
                fails          = [int]$Matches[4]
                percent_fail   = [math]::Round(([int]$Matches[4] / [math]::Max([int]$Matches[3], 1)) * 100, 2)
                last_error     = $Matches[5].Trim()
            }
        }
    }
}
catch {
    Write-Warning "Failed to execute repadmin /replsummary: $_"
}

# 2. DCDiag Test Results
Write-Host "    [2/3] Collecting DC Health Diagnostics (DCDiag)..." -ForegroundColor Yellow
$dcdiagResults = @()
$testNames = @('Connectivity', 'Advertising', 'DFSREvent', 'FrsEvent', 'KccEvent', 'Replications', 'Services', 'SystemLog')

foreach ($test in $testNames) {
    try {
        $targetDc = if ($Server) { $Server } else { $env:COMPUTERNAME }
        $cmd = "dcdiag /test:$test /s:$targetDc"
        $dcOut = Invoke-Expression $cmd 2>&1
        $passed = ($dcOut -match 'passed test') -and (-not ($dcOut -match 'failed test'))
        
        $dcdiagResults += [ordered]@{
            test_name = $test
            passed    = [bool]$passed
            output_snippet = ($dcOut | Select-Object -First 10) -join "`n"
        }
    }
    catch {
        $dcdiagResults += [ordered]@{
            test_name = $test
            passed    = $false
            output_snippet = "Execution error: $_"
        }
    }
}

# 3. Critical AD Event Log Entries (Last 24 Hours)
Write-Host "    [3/3] Inspecting Critical AD Event Logs..." -ForegroundColor Yellow
$eventAlerts = @()
$adLogs = @('Directory Service', 'DNS Server', 'DFS Replication', 'System', 'Security')
$adEventIDs = @(1311, 1864, 4012, 4768, 4776, 5014, 2092)

foreach ($logName in $adLogs) {
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = $logName
            StartTime = (Get-Date).AddHours(-24)
            Id        = $adEventIDs
        } -MaxEvents 50 -ErrorAction SilentlyContinue

        foreach ($evt in $events) {
            $eventAlerts += [ordered]@{
                time_created = $evt.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                log_name     = $logName
                event_id     = $evt.Id
                level        = $evt.LevelDisplayName
                source       = $evt.ProviderName
                message      = ($evt.Message -split "`n")[0]
            }
        }
    }
    catch {
        # Log empty or missing
    }
}

# Construct Final Telemetry Payload
$telemetryData = [ordered]@{
    collected_at      = $collectedAt
    target_server     = (if ($Server) { $Server } else { $env:COMPUTERNAME })
    replication_summary = $repadminSummary
    dcdiag_checks     = $dcdiagResults
    event_alerts      = $eventAlerts
}

# Export JSON
Write-Host "[+] Writing Live Telemetry to '$OutputPath'..." -ForegroundColor Cyan
$jsonContent = $telemetryData | ConvertTo-Json -Depth 6
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$resolvedDir = (Split-Path $OutputPath -Parent)
if (-not $resolvedDir) { $resolvedDir = '.' }
[System.IO.File]::WriteAllText("$resolvedDir\$(Split-Path $OutputPath -Leaf)", $jsonContent, $utf8NoBom)

Write-Host "[+] Telemetry collection completed successfully!" -ForegroundColor Green
