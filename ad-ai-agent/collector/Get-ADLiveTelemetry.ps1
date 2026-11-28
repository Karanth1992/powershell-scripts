<#
.SYNOPSIS
    Gathers live Active Directory health indicators, DCDiag check results, Repadmin summaries,
    and Directory Services/Security event log warnings.

.DESCRIPTION
    Phase 2 (Live Monitoring Telemetry) of the AI-Powered Active Directory Monitoring Agent (`ad-ai-agent`).
    Parses DC health indicators into `ad_live_telemetry.json` for consumption by the AI diagnostic engine.

    Read-only. Runs repadmin.exe and dcdiag.exe (RPC/LDAP to the domain
    controllers) and reads event logs on the target DC with Get-WinEvent (RPC).
    WinRM is not used.

.PARAMETER Server
    Domain Controller to run dcdiag against and read event logs from.
    If omitted: the local computer when it is a domain controller, otherwise
    a domain controller located through the DC locator for the current domain.
    The repadmin replication summary always covers all DCs.

.PARAMETER OutputPath
    Path where the live telemetry JSON snapshot is written (UTF-8, no BOM).
    Defaults to .\ad_live_telemetry.json. The folder is created if missing.

.EXAMPLE
    .\Get-ADLiveTelemetry.ps1 -OutputPath "C:\Temp\ad_live_telemetry.json"

.EXAMPLE
    .\Get-ADLiveTelemetry.ps1 -Server DC01.corp.contoso.com

.NOTES
    Runs on Windows PowerShell 5.1 or PowerShell 7.x. Requires repadmin.exe and
    dcdiag.exe (RSAT AD DS tools or a DC) and rights to read DC event logs.
    The JSON keys (replication_summary[].target_dc/fails/last_error,
    dcdiag_checks[].test_name/passed, event_alerts[].event_id/message,
    target_server) are consumed by engine/diagnostic_rules.py; keep them stable.

    Change log:
    2026-11-28 - Bug fixes found by testing against a live domain
      - The output file was always EMPTY while the script still printed
        "completed successfully": "(if (...) {...} else {...})" is not a
        valid expression ('if' is parsed as a command name), and
        $ErrorActionPreference = 'SilentlyContinue' hid that error, so the
        telemetry object was never built. Fixed, and SilentlyContinue removed.
      - The replication summary was always empty: "/string_binding" is not
        a valid repadmin /replsummary option, and the line parser did not
        allow for the "largest delta" column. Both fixed; each row now also
        records direction (Source/Destination) and largest_delta.
      - Without -Server the script ran dcdiag against $env:COMPUTERNAME and
        read local event logs, which on a member server or management host
        is not a DC at all. It now finds a DC (see -Server).
      - dcdiag is now called directly instead of through Invoke-Expression.
      - The output folder is created if needed and the script fails with
        exit code 1 if the JSON could not be written.
#>

[CmdletBinding()]
param(
    [string]$Server,

    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = '.\ad_live_telemetry.json'
)

Set-StrictMode -Version Latest
# 'Continue', not 'Stop': in Windows PowerShell 5.1 native stderr redirected
# with 2>&1 becomes error records, which 'Stop' would turn into exceptions.
$ErrorActionPreference = 'Continue'

function Resolve-TelemetryTargetDC {
    <#
    .SYNOPSIS
        Returns the DC to diagnose: the explicit -Server, the local computer if
        it is a DC, or a DC found through the DC locator.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$RequestedServer)

    if ($RequestedServer) { return $RequestedServer }

    $domainRole = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole
    if ($domainRole -ge 4) {
        return $env:COMPUTERNAME
    }

    $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    return $domain.FindDomainController().Name
}

Write-Host "[+] Initializing AD Live Telemetry Collector..." -ForegroundColor Cyan

$collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

try {
    $targetDc = Resolve-TelemetryTargetDC -RequestedServer $Server
}
catch {
    Write-Error "Could not determine a domain controller to query. Use -Server. $($_.Exception.Message)"
    exit 1
}
Write-Host "    Target DC: $targetDc" -ForegroundColor DarkCyan

# 1. Repadmin Replication Summary (all DCs)
Write-Host "    [1/3] Collecting Replication Telemetry (Repadmin)..." -ForegroundColor Yellow
$repadminSummary = [System.Collections.Generic.List[object]]::new()
try {
    $repOut = @(& repadmin.exe /replsummary 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "repadmin /replsummary exited with code $LASTEXITCODE."
    }

    $direction = 'Unknown'
    foreach ($line in $repOut) {
        if ($line -match '^\s*Source DSA') { $direction = 'Source'; continue }
        if ($line -match '^\s*Destination DSA') { $direction = 'Destination'; continue }

        # e.g. " DC-1    06d.04h:42m:22s    5 /   5  100  (1722) The RPC server is unavailable."
        if ($line -match '^\s*(\S+)\s+(\S+)\s+(\d+)\s*/\s*(\d+)\s+(\d+)\s*(.*)$') {
            $fails = [int]$Matches[3]
            $total = [int]$Matches[4]
            $repadminSummary.Add([ordered]@{
                target_dc     = $Matches[1]
                total_links   = $total
                fails         = $fails
                percent_fail  = [math]::Round(($fails / [math]::Max($total, 1)) * 100, 2)
                last_error    = $Matches[6].Trim()
                direction     = $direction
                largest_delta = $Matches[2]
            })
        }
    }

    if ($repadminSummary.Count -eq 0) {
        Write-Warning "No replication summary rows were parsed. repadmin output: $(($repOut | Select-Object -First 5) -join ' | ')"
    }
}
catch {
    Write-Warning "Failed to execute repadmin /replsummary: $($_.Exception.Message)"
}

# 2. DCDiag Test Results (target DC)
Write-Host "    [2/3] Collecting DC Health Diagnostics (DCDiag)..." -ForegroundColor Yellow
$dcdiagResults = [System.Collections.Generic.List[object]]::new()
$testNames = @('Connectivity', 'Advertising', 'DFSREvent', 'FrsEvent', 'KccEvent', 'Replications', 'Services', 'SystemLog')

foreach ($test in $testNames) {
    try {
        $dcOut = @(& dcdiag.exe "/test:$test" "/s:$targetDc" 2>&1 | ForEach-Object { "$_" })
        $passed = (@($dcOut -match 'passed test').Count -gt 0) -and (@($dcOut -match 'failed test').Count -eq 0)

        $dcdiagResults.Add([ordered]@{
            test_name      = $test
            passed         = [bool]$passed
            output_snippet = (($dcOut | Where-Object { $_ -match '\S' }) | Select-Object -Last 10) -join "`n"
        })
    }
    catch {
        $dcdiagResults.Add([ordered]@{
            test_name      = $test
            passed         = $false
            output_snippet = "Execution error: $($_.Exception.Message)"
        })
    }
}

# 3. Critical AD Event Log Entries (Last 24 Hours, target DC)
Write-Host "    [3/3] Inspecting Critical AD Event Logs..." -ForegroundColor Yellow
$eventAlerts = [System.Collections.Generic.List[object]]::new()
$adLogs = @('Directory Service', 'DNS Server', 'DFS Replication', 'System', 'Security')
$adEventIDs = @(1311, 1864, 4012, 4768, 4776, 5014, 2092)
$isLocalTarget = $targetDc -eq $env:COMPUTERNAME -or $targetDc -like "$($env:COMPUTERNAME).*"

foreach ($logName in $adLogs) {
    $winEventArgs = @{
        FilterHashtable = @{
            LogName   = $logName
            StartTime = (Get-Date).AddHours(-24)
            Id        = $adEventIDs
        }
        MaxEvents   = 50
        ErrorAction = 'Stop'
    }
    if (-not $isLocalTarget) { $winEventArgs['ComputerName'] = $targetDc }

    try {
        $events = @(Get-WinEvent @winEventArgs)
    }
    catch {
        # "No events were found" is the normal empty result; anything else is reported.
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            Write-Warning "Could not read '$logName' on ${targetDc}: $($_.Exception.Message)"
        }
        continue
    }

    foreach ($evt in $events) {
        $eventAlerts.Add([ordered]@{
            time_created = $evt.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            log_name     = $logName
            event_id     = $evt.Id
            level        = $evt.LevelDisplayName
            source       = $evt.ProviderName
            message      = if ($evt.Message) { ($evt.Message -split "`n")[0].Trim() } else { '' }
        })
    }
}

# Construct Final Telemetry Payload
$telemetryData = [ordered]@{
    collected_at        = $collectedAt
    target_server       = $targetDc
    replication_summary = @($repadminSummary)
    dcdiag_checks       = @($dcdiagResults)
    event_alerts        = @($eventAlerts)
}

# Export JSON
Write-Host "[+] Writing Live Telemetry to '$OutputPath'..." -ForegroundColor Cyan
try {
    # Resolves relative paths against the PowerShell location (not the
    # process directory) and works for paths that do not exist yet.
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $outputDir = Split-Path -Path $fullPath -Parent
    if (-not (Test-Path -LiteralPath $outputDir)) {
        New-Item -ItemType Directory -Path $outputDir -Force -ErrorAction Stop | Out-Null
    }

    $jsonContent = $telemetryData | ConvertTo-Json -Depth 6
    if ([string]::IsNullOrWhiteSpace($jsonContent)) {
        throw 'Telemetry serialized to an empty document.'
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($fullPath, $jsonContent, $utf8NoBom)
}
catch {
    Write-Error "Failed to write telemetry to '$OutputPath': $($_.Exception.Message)"
    exit 1
}

Write-Host ("[+] Telemetry collection completed: {0} replication row(s), {1} dcdiag test(s) ({2} failed), {3} event(s)." -f `
    $repadminSummary.Count, $dcdiagResults.Count, @($dcdiagResults | Where-Object { -not $_.passed }).Count, $eventAlerts.Count) -ForegroundColor Green
