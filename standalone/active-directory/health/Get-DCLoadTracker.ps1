<#
.SYNOPSIS
    Tracks, records, and analyzes real-time and historical activities and load
    on Active Directory Domain Controllers.

.DESCRIPTION
    Get-DCLoadTracker is an enterprise-grade diagnostic and performance tracking
    tool for Active Directory Domain Controllers. It collects and correlates
    telemetry across four key operational layers:

    1. Host & Engine Resources:
       - Total CPU % vs. LSASS.exe CPU %
       - Available Memory & LSASS working set
       - NTDS database drive read/write latency and queue depth

    2. Directory Services (NTDS & LDAP):
       - Active LDAP client sessions and bind latency
       - LDAP search and write throughput (searches/sec, writes/sec)
       - Internal Directory Services thread pool utilization (DS Threads in Use)

    3. Authentication Subsystems:
       - Kerberos KDC AS & TGS requests/sec
       - NTLM Netlogon semaphore bottlenecks (Waiters, Hold Time, Timeouts)
         for MaxConcurrentApi starvation detection

    4. Activity & Security Telemetry:
       - Expensive / Inefficient LDAP queries (Directory Service Event 1644)
       - Top talkers: Client IPs generating high LDAP query load
       - Failed authentications & brute force signals (Security Event 4625 / 4771)
       - NTLM credential validation load (Security Event 4776)
       - Active Directory replication partner health and failure tracking

    Outputs results as structured pipeline objects, an interactive console
    dashboard, or exports to HTML, JSON, or CSV.

.PARAMETER ComputerName
    Specifies one or more Domain Controller hostnames or FQDNs to analyze.
    Defaults to localhost ($env:COMPUTERNAME).

.PARAMETER AllDomainControllers
    Discovers and tracks all domain controllers in the current Active Directory
    domain via the ActiveDirectory module.

.PARAMETER SampleIntervalSeconds
    Number of seconds between performance counter samples. Default is 3.

.PARAMETER SampleCount
    Number of performance counter samples to collect and average. Default is 2.

.PARAMETER HoursToInspect
    Time window in hours for historical event log inspection (Security and
    Directory Service logs). Default is 1.

.PARAMETER TopTalkerLimit
    Maximum number of top client IPs to display in the top talkers ranking. Default is 10.

.PARAMETER SkipEventAnalysis
    Skips event log queries (Security & Directory Service logs) for fast,
    counters-only performance checks.

.PARAMETER SkipReplicationCheck
    Skips AD replication health inspection.

.PARAMETER Continuous
    Enables continuous live monitoring mode, refreshing metrics at the specified
    interval until stopped with Ctrl+C.

.PARAMETER ExportHtml
    Optional file path to generate a styled, standalone HTML diagnostic report.

.PARAMETER ExportJson
    Optional file path to export the complete analysis data in JSON format.

.PARAMETER ExportCsv
    Optional file path to export the performance counter metrics as a CSV file.

.EXAMPLE
    .\Get-DCLoadTracker.ps1
    Analyzes the local Domain Controller using default settings.

.EXAMPLE
    .\Get-DCLoadTracker.ps1 -ComputerName "DC01.corp.contoso.com","DC02.corp.contoso.com"
    Analyzes specific Domain Controllers.

.EXAMPLE
    .\Get-DCLoadTracker.ps1 -AllDomainControllers -HoursToInspect 2 -ExportHtml "C:\Reports\DCLoadReport.html"
    Sweeps all domain controllers in the forest domain, inspects 2 hours of event
    logs, and outputs a standalone HTML report.

.EXAMPLE
    .\Get-DCLoadTracker.ps1 -Continuous -SampleIntervalSeconds 5
    Runs in live continuous monitoring mode for real-time load tracking.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Version:  1.1
    Requires: Windows PowerShell 5.1 or PowerShell 7+
              Local or delegated Administrator rights on target DCs

    Version 1.1 changes (2026-11-28, found by testing against Server 2025 DCs):
    - Bug fix: the KDC counters were read from "\Security System-Wide
      Summary\KDC AS/TGS Requests/sec", which does not exist. The set is
      "\Security System-Wide Statistics" and the counters are
      "KDC AS Requests" / "KDC TGS Requests". Because all counters were read
      in one Get-Counter call, that one bad path zeroed EVERY metric
      (CPU, memory, disk, LDAP) and the DC was still rated Healthy.
    - Missing counters no longer break the whole sample: unavailable paths
      are skipped, listed in the new PerfMetrics.MissingCounters field, and
      reported as a WARNING finding.
    - If no counters can be read, Evaluation.Status is now "Unknown" with a
      finding saying load was not evaluated, instead of "Healthy".
    - Bug fix: a single Get-ADReplicationFailure result made
      ReplicationFailures an empty ADPropertyValueCollection (.Count on an
      AD object), so replication failures never raised the status to
      Critical and PartnerCount printed a type name. Results are now
      wrapped in @() before counting.
    - A replication "Warning" (consecutive partner failures, or the check
      itself failing) now raises the evaluation to Warning.
#>

[CmdletBinding(DefaultParameterSetName = 'Default')]
param (
    [Parameter(Position = 0, ParameterSetName = 'Default')]
    [string[]]$ComputerName = @($env:COMPUTERNAME),

    [Parameter(ParameterSetName = 'AllDCs')]
    [switch]$AllDomainControllers,

    [Parameter()]
    [ValidateRange(1, 60)]
    [int]$SampleIntervalSeconds = 3,

    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$SampleCount = 2,

    [Parameter()]
    [ValidateRange(1, 168)]
    [int]$HoursToInspect = 1,

    [Parameter()]
    [ValidateRange(1, 50)]
    [int]$TopTalkerLimit = 10,

    [Parameter()]
    [switch]$SkipEventAnalysis,

    [Parameter()]
    [switch]$SkipReplicationCheck,

    [Parameter()]
    [switch]$Continuous,

    [Parameter()]
    [string]$ExportHtml,

    [Parameter()]
    [string]$ExportJson,

    [Parameter()]
    [string]$ExportCsv
)

# Windows PowerShell 5.1 needs -NoTypeInformation to keep '#TYPE' lines out of CSV
# files. PowerShell 7 never writes them, and 7.7+ warns that the switch is
# obsolete, so it is only passed on 5.1 (splatted into each Export-Csv call).
$csvTypeInfo = if ($PSVersionTable.PSVersion.Major -lt 6) { @{ NoTypeInformation = $true } } else { @{} }

# -----------------------------------------------------------------------------
# Internal Threshold Configuration
# -----------------------------------------------------------------------------
$script:Thresholds = @{
    TotalCpuWarningPct       = 70.0
    TotalCpuCriticalPct      = 85.0
    LsassCpuWarningPct       = 40.0
    LsassCpuCriticalPct      = 70.0
    MemAvailableWarningMB    = 1024
    MemAvailableCriticalMB   = 512
    DiskLatencyWarningSec    = 0.015  # 15 ms
    DiskLatencyCriticalSec   = 0.025  # 25 ms
    LdapBindTimeWarningMs    = 50.0   # 50 ms
    LdapBindTimeCriticalMs   = 100.0  # 100 ms
    DsThreadsWarning         = 12
    DsThreadsCritical        = 20
    NetlogonWaitersWarning   = 1
    NetlogonTimeoutsCritical = 1
    FailedLogonsWarningHr    = 100
    FailedLogonsCriticalHr   = 500
}

# -----------------------------------------------------------------------------
# Helper: Fast TCP Reachability Test
# -----------------------------------------------------------------------------
function Test-TcpPortWithTimeout {
    param (
        [string]$Target,
        [int]$Port = 389,
        [int]$TimeoutMs = 2500
    )

    try {
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $iar = $tcpClient.BeginConnect($Target, $Port, $null, $null)
        $wait = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $wait) {
            $tcpClient.Close()
            return $false
        }
        $tcpClient.EndConnect($iar)
        $tcpClient.Close()
        return $true
    }
    catch {
        return $false
    }
}

# -----------------------------------------------------------------------------
# Helper: Performance Counters Retrieval & Averaging
# -----------------------------------------------------------------------------
function Get-DCPerformanceMetrics {
    param (
        [string]$TargetDC,
        [int]$IntervalSec,
        [int]$Samples
    )

    $results = [ordered]@{
        TargetDC                  = $TargetDC
        CollectionTimestamp       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        TotalCpuPercent           = 0.0
        LsassCpuPercent           = 0.0
        AvailableMemoryMB         = 0.0
        LsassWorkingSetMB         = 0.0
        DiskQueueLength           = 0.0
        DiskReadLatencySec        = 0.0
        DiskWriteLatencySec       = 0.0
        LdapClientSessions        = 0
        LdapSearchesPerSec        = 0.0
        LdapWritesPerSec          = 0.0
        LdapBindTimeMs            = 0.0
        DsThreadsInUse            = 0
        KdcAsRequestsPerSec       = 0.0
        KdcTgsRequestsPerSec      = 0.0
        NetlogonSemaphoreWaiters  = 0
        NetlogonSemaphoreTimeouts = 0
        NetlogonAverageHoldTimeMs = 0.0
        CountersAvailable         = $true
        CounterErrorMessage       = $null
        MissingCounters           = @()
    }

    # Define core counter paths
    $counterPaths = @(
        "\Processor(_Total)\% Processor Time",
        "\Process(lsass)\% Processor Time",
        "\Process(lsass)\Working Set",
        "\Memory\Available MBytes",
        "\PhysicalDisk(_Total)\Current Disk Queue Length",
        "\PhysicalDisk(_Total)\Avg. Disk sec/Read",
        "\PhysicalDisk(_Total)\Avg. Disk sec/Write",
        "\NTDS\LDAP Client Sessions",
        "\NTDS\LDAP Searches/sec",
        "\NTDS\LDAP Writes/sec",
        "\NTDS\LDAP Bind Time",
        "\NTDS\DS Threads in Use",
        # Counter set is "Security System-Wide Statistics"; the counters carry
        # no "/sec" suffix but are rate counters (cooked value = requests/sec).
        "\Security System-Wide Statistics\KDC AS Requests",
        "\Security System-Wide Statistics\KDC TGS Requests"
    )

    # Prefix with target computer if remote
    $isLocal = ($TargetDC -eq '.' -or $TargetDC -eq 'localhost' -or $TargetDC -eq $env:COMPUTERNAME -or $TargetDC -eq "$($env:COMPUTERNAME).$($env:USERDNSDOMAIN)")
    $targetPrefix = if ($isLocal) { "" } else { "\\$TargetDC" }

    $resolvedPaths = @()
    foreach ($cp in $counterPaths) {
        $resolvedPaths += "$targetPrefix$cp"
    }

    try {
        # One missing counter makes a batch Get-Counter call fail as a whole,
        # which used to zero every metric. On failure, probe each path, keep
        # the ones that exist, sample those, and record what was skipped.
        try {
            $counterData = Get-Counter -Counter $resolvedPaths -SampleInterval $IntervalSec -MaxSamples $Samples -ErrorAction Stop
        }
        catch {
            $batchError = $_.Exception.Message
            $validPaths = [System.Collections.Generic.List[string]]::new()
            $missingPaths = [System.Collections.Generic.List[string]]::new()
            foreach ($path in $resolvedPaths) {
                try {
                    $null = Get-Counter -Counter $path -MaxSamples 1 -ErrorAction Stop
                    $validPaths.Add($path)
                }
                catch {
                    $missingPaths.Add($path)
                }
            }
            $results.MissingCounters = @($missingPaths)
            if ($validPaths.Count -eq 0) {
                throw "No performance counters could be read from $TargetDC. $batchError"
            }
            $results.CounterErrorMessage = "Skipped $($missingPaths.Count) unavailable counter(s): $($missingPaths -join '; ')"
            $counterData = Get-Counter -Counter $validPaths.ToArray() -SampleInterval $IntervalSec -MaxSamples $Samples -ErrorAction Stop
        }

        # Helper to extract average cooked value across collected samples
        function Get-AvgCookedValue {
            param ($samplesObj, [string]$matchPattern)
            $matchedSamples = @()
            foreach ($sampleSet in $samplesObj) {
                foreach ($read in $sampleSet.CounterSamples) {
                    if ($read.Path -like "*$matchPattern*") {
                        $matchedSamples += $read.CookedValue
                    }
                }
            }
            if ($matchedSamples.Count -gt 0) {
                return ($matchedSamples | Measure-Object -Average).Average
            }
            return 0.0
        }

        $results.TotalCpuPercent        = [math]::Round((Get-AvgCookedValue $counterData "\Processor(_Total)\% Processor Time"), 2)
        $results.LsassCpuPercent        = [math]::Round((Get-AvgCookedValue $counterData "\Process(lsass)\% Processor Time"), 2)
        $results.AvailableMemoryMB      = [math]::Round((Get-AvgCookedValue $counterData "\Memory\Available MBytes"), 2)
        $rawLsassBytes                  = Get-AvgCookedValue $counterData "\Process(lsass)\Working Set"
        $results.LsassWorkingSetMB      = [math]::Round(($rawLsassBytes / 1MB), 2)

        $results.DiskQueueLength        = [math]::Round((Get-AvgCookedValue $counterData "\PhysicalDisk(_Total)\Current Disk Queue Length"), 2)
        $results.DiskReadLatencySec     = [math]::Round((Get-AvgCookedValue $counterData "\PhysicalDisk(_Total)\Avg. Disk sec/Read"), 4)
        $results.DiskWriteLatencySec    = [math]::Round((Get-AvgCookedValue $counterData "\PhysicalDisk(_Total)\Avg. Disk sec/Write"), 4)

        $results.LdapClientSessions     = [int](Get-AvgCookedValue $counterData "\NTDS\LDAP Client Sessions")
        $results.LdapSearchesPerSec     = [math]::Round((Get-AvgCookedValue $counterData "\NTDS\LDAP Searches/sec"), 2)
        $results.LdapWritesPerSec       = [math]::Round((Get-AvgCookedValue $counterData "\NTDS\LDAP Writes/sec"), 2)
        $results.LdapBindTimeMs         = [math]::Round((Get-AvgCookedValue $counterData "\NTDS\LDAP Bind Time"), 2)
        $results.DsThreadsInUse         = [int](Get-AvgCookedValue $counterData "\NTDS\DS Threads in Use")

        $results.KdcAsRequestsPerSec    = [math]::Round((Get-AvgCookedValue $counterData "\Security System-Wide Statistics\KDC AS Requests"), 2)
        $results.KdcTgsRequestsPerSec   = [math]::Round((Get-AvgCookedValue $counterData "\Security System-Wide Statistics\KDC TGS Requests"), 2)
    }
    catch {
        $results.CountersAvailable   = $false
        $results.CounterErrorMessage = $_.Exception.Message
    }

    # Query Netlogon MaxConcurrentApi counters separately (may not be instantiated if no NTLM traffic has passed)
    try {
        $netlogonPattern = "$targetPrefix\Netlogon(*)\Semaphore Waiters"
        $nlData = Get-Counter -Counter $netlogonPattern -SampleInterval 1 -MaxSamples 1 -ErrorAction SilentlyContinue
        if ($nlData) {
            $totalWaiters = 0
            foreach ($item in $nlData.CounterSamples) {
                $totalWaiters += [int]$item.CookedValue
            }
            $results.NetlogonSemaphoreWaiters = $totalWaiters
        }

        $timeoutsPattern = "$targetPrefix\Netlogon(*)\Semaphore Timeouts"
        $toData = Get-Counter -Counter $timeoutsPattern -SampleInterval 1 -MaxSamples 1 -ErrorAction SilentlyContinue
        if ($toData) {
            $totalTimeouts = 0
            foreach ($item in $toData.CounterSamples) {
                $totalTimeouts += [int]$item.CookedValue
            }
            $results.NetlogonSemaphoreTimeouts = $totalTimeouts
        }
    }
    catch {
        # Netlogon instances not present or not accessible
    }

    return [PSCustomObject]$results
}

# -----------------------------------------------------------------------------
# Helper: Event Log Activity & Top Talkers Retrieval
# -----------------------------------------------------------------------------
function Get-DCEventActivity {
    param (
        [string]$TargetDC,
        [int]$Hours,
        [int]$Limit
    )

    $activity = [ordered]@{
        TargetDC                     = $TargetDC
        StartTime                    = (Get-Date).AddHours(-$Hours).ToString("yyyy-MM-dd HH:mm:ss")
        EndTime                      = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        ExpensiveLdapQueriesCount    = 0
        FailedLogonCount             = 0
        NtlmValidationCount          = 0
        KerberosPreAuthFailuresCount = 0
        NetworkLogonCount            = 0
        TopLdapClientIPs             = @()
        TopFailedLogonIPs            = @()
        TopFailedAccounts            = @()
        TopExpensiveQueries          = @()
        EventLogsAccessible          = $true
        EventLogErrorMessage         = $null
    }

    $startTime = (Get-Date).AddHours(-$Hours)
    $isLocal = ($TargetDC -eq '.' -or $TargetDC -eq 'localhost' -or $TargetDC -eq $env:COMPUTERNAME -or $TargetDC -eq "$($env:COMPUTERNAME).$($env:USERDNSDOMAIN)")
    $computerParam = if ($isLocal) { $null } else { $TargetDC }

    # 1. Directory Service Log: Expensive LDAP Queries (Event 1644)
    try {
        $filterDS = @{
            LogName   = 'Directory Service'
            Id        = 1644
            StartTime = $startTime
        }

        $dsQueryParam = @{ FilterHashtable = $filterDS; ErrorAction = 'Stop' }
        if ($computerParam) { $dsQueryParam['ComputerName'] = $computerParam }

        $dsEvents = Get-WinEvent @dsQueryParam
        if ($dsEvents) {
            $activity.ExpensiveLdapQueriesCount = $dsEvents.Count
            $clientIpCounts = @{}
            $expensiveList = @()

            foreach ($evt in $dsEvents) {
                # Event 1644 format contains Client, Starting Node, Filter, Search Scope, Visited entries, etc.
                $msg = $evt.Message
                $clientIP = "Unknown"
                if ($msg -match 'Client:\s*([^\r\n]+)') {
                    $clientIP = $matches[1].Trim()
                }

                $filter = "Unknown"
                if ($msg -match 'Filter:\s*([^\r\n]+)') {
                    $filter = $matches[1].Trim()
                }

                $visited = 0
                if ($msg -match 'Entries examined:\s*(\d+)') {
                    $visited = [int]$matches[1]
                }

                $elapsed = 0
                if ($msg -match 'Elapsed Time \(msecs\):\s*(\d+)') {
                    $elapsed = [int]$matches[1]
                }

                if ($clientIpCounts.ContainsKey($clientIP)) {
                    $clientIpCounts[$clientIP]++
                }
                else {
                    $clientIpCounts[$clientIP] = 1
                }

                $expensiveList += [PSCustomObject]@{
                    TimeCreated = $evt.TimeCreated
                    Client      = $clientIP
                    Filter      = $filter
                    Examined    = $visited
                    ElapsedMs   = $elapsed
                }
            }

            $activity.TopLdapClientIPs = $clientIpCounts.GetEnumerator() |
                Sort-Object Value -Descending |
                Select-Object -First $Limit -Property @{N='ClientIP';E={$_.Key}}, @{N='QueryCount';E={$_.Value}}

            $activity.TopExpensiveQueries = $expensiveList |
                Sort-Object ElapsedMs -Descending |
                Select-Object -First 5
        }
    }
    catch {
        # Event 1644 may have 0 events or field engineering logging not enabled (level 0)
        if ($_.Exception.Message -notlike "*No events were found*") {
            $activity.EventLogErrorMessage = "Directory Service: $($_.Exception.Message)"
        }
    }

    # 2. Security Log: Failed Logons (4625), NTLM (4776), Kerberos Pre-auth fail (4771)
    try {
        $filterSec = @{
            LogName   = 'Security'
            Id        = @(4625, 4771, 4776)
            StartTime = $startTime
        }

        $secQueryParam = @{ FilterHashtable = $filterSec; ErrorAction = 'Stop' }
        if ($computerParam) { $secQueryParam['ComputerName'] = $computerParam }

        $secEvents = Get-WinEvent @secQueryParam
        if ($secEvents) {
            $failedIpCounts = @{}
            $failedAcctCounts = @{}
            $ntlmCount = 0
            $kerbFailCount = 0
            $logonFailCount = 0

            foreach ($evt in $secEvents) {
                switch ($evt.Id) {
                    4625 {
                        $logonFailCount++
                        $xml = [xml]$evt.ToXml()
                        $ip = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
                        $acct = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'

                        if ($ip -and $ip -ne '-' -and $ip -ne '127.0.0.1') {
                            if ($failedIpCounts.ContainsKey($ip)) { $failedIpCounts[$ip]++ }
                            else { $failedIpCounts[$ip] = 1 }
                        }
                        if ($acct -and $acct -ne '-') {
                            if ($failedAcctCounts.ContainsKey($acct)) { $failedAcctCounts[$acct]++ }
                            else { $failedAcctCounts[$acct] = 1 }
                        }
                    }
                    4771 {
                        $kerbFailCount++
                    }
                    4776 {
                        $ntlmCount++
                    }
                }
            }

            $activity.FailedLogonCount             = $logonFailCount
            $activity.NtlmValidationCount          = $ntlmCount
            $activity.KerberosPreAuthFailuresCount = $kerbFailCount

            $activity.TopFailedLogonIPs = $failedIpCounts.GetEnumerator() |
                Sort-Object Value -Descending |
                Select-Object -First $Limit -Property @{N='SourceIP';E={$_.Key}}, @{N='FailureCount';E={$_.Value}}

            $activity.TopFailedAccounts = $failedAcctCounts.GetEnumerator() |
                Sort-Object Value -Descending |
                Select-Object -First $Limit -Property @{N='AccountName';E={$_.Key}}, @{N='FailureCount';E={$_.Value}}
        }
    }
    catch {
        if ($_.Exception.Message -notlike "*No events were found*") {
            if ($activity.EventLogErrorMessage) {
                $activity.EventLogErrorMessage += "; Security: $($_.Exception.Message)"
            }
            else {
                $activity.EventLogErrorMessage = "Security: $($_.Exception.Message)"
            }
        }
    }

    return [PSCustomObject]$activity
}

# -----------------------------------------------------------------------------
# Helper: Replication & Health Checks
# -----------------------------------------------------------------------------
function Get-DCReplicationHealth {
    param (
        [string]$TargetDC
    )

    $repInfo = [ordered]@{
        TargetDC             = $TargetDC
        ReplicationStatus    = 'Healthy'
        ReplicationFailures  = 0
        PartnerCount         = 0
        CheckErrorMessage    = $null
    }

    # Verify ActiveDirectory module
    if (-not (Get-Module -Name ActiveDirectory -ListAvailable)) {
        $repInfo.ReplicationStatus = 'Skipped (ActiveDirectory module unavailable)'
        return [PSCustomObject]$repInfo
    }

    try {
        Import-Module ActiveDirectory -ErrorAction Stop

        # @() is required: for a single result, .Count on an AD object returns
        # an empty ADPropertyValueCollection instead of 1, so "-gt 0" was false
        # and the failure never reached the evaluation.
        $replFailures = @(Get-ADReplicationFailure -Target $TargetDC -ErrorAction Stop)
        if ($replFailures.Count -gt 0) {
            $repInfo.ReplicationFailures = $replFailures.Count
            $repInfo.ReplicationStatus   = 'Critical'
        }

        $partners = @(Get-ADReplicationPartnerMetadata -Target $TargetDC -Scope Server -ErrorAction Stop)
        if ($partners.Count -gt 0) {
            $repInfo.PartnerCount = $partners.Count
            $consecutiveFailures = @($partners | Where-Object { $_.ConsecutiveFailureCount -gt 0 }).Count
            if ($consecutiveFailures -gt 0 -and $repInfo.ReplicationStatus -eq 'Healthy') {
                $repInfo.ReplicationStatus = 'Warning'
            }
        }
    }
    catch {
        $repInfo.ReplicationStatus = 'Warning'
        $repInfo.CheckErrorMessage = $_.Exception.Message
    }

    return [PSCustomObject]$repInfo
}

# -----------------------------------------------------------------------------
# Helper: Automated Threshold Evaluation & Health Scoring
# -----------------------------------------------------------------------------
function Test-DCLoadHealth {
    param (
        [psobject]$PerfMetrics,
        [psobject]$EventActivity,
        [psobject]$ReplicationHealth
    )

    $findings = @()
    $status = 'Healthy'

    # 1. Total CPU
    if ($PerfMetrics.TotalCpuPercent -ge $script:Thresholds.TotalCpuCriticalPct) {
        $status = 'Critical'
        $findings += "CRITICAL: Total CPU load is extreme ($($PerfMetrics.TotalCpuPercent)%). Risk of query queuing."
    }
    elseif ($PerfMetrics.TotalCpuPercent -ge $script:Thresholds.TotalCpuWarningPct) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: Elevated total CPU load ($($PerfMetrics.TotalCpuPercent)%)."
    }

    # 2. LSASS CPU
    if ($PerfMetrics.LsassCpuPercent -ge $script:Thresholds.LsassCpuCriticalPct) {
        $status = 'Critical'
        $findings += "CRITICAL: LSASS process CPU is high ($($PerfMetrics.LsassCpuPercent)%). Directory operations are saturating compute."
    }
    elseif ($PerfMetrics.LsassCpuPercent -ge $script:Thresholds.LsassCpuWarningPct) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: Elevated LSASS CPU usage ($($PerfMetrics.LsassCpuPercent)%). Check LDAP query volume or Kerberos request spikes."
    }

    # 3. Available Memory
    if ($PerfMetrics.AvailableMemoryMB -lt $script:Thresholds.MemAvailableCriticalMB -and $PerfMetrics.AvailableMemoryMB -gt 0) {
        $status = 'Critical'
        $findings += "CRITICAL: Available memory is critically low ($($PerfMetrics.AvailableMemoryMB) MB)."
    }
    elseif ($PerfMetrics.AvailableMemoryMB -lt $script:Thresholds.MemAvailableWarningMB -and $PerfMetrics.AvailableMemoryMB -gt 0) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: Low available memory ($($PerfMetrics.AvailableMemoryMB) MB)."
    }

    # 4. Disk Latency
    $maxDiskLat = [math]::Max($PerfMetrics.DiskReadLatencySec, $PerfMetrics.DiskWriteLatencySec)
    $maxDiskLatMs = [math]::Round($maxDiskLat * 1000, 1)
    if ($maxDiskLat -ge $script:Thresholds.DiskLatencyCriticalSec) {
        $status = 'Critical'
        $findings += "CRITICAL: NTDS Disk latency is severe (${maxDiskLatMs} ms). Disk bottleneck on AD database/logs."
    }
    elseif ($maxDiskLat -ge $script:Thresholds.DiskLatencyWarningSec) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: Elevated disk latency (${maxDiskLatMs} ms). Monitor database volume I/O."
    }

    # 5. LDAP Bind Time
    if ($PerfMetrics.LdapBindTimeMs -ge $script:Thresholds.LdapBindTimeCriticalMs) {
        $status = 'Critical'
        $findings += "CRITICAL: LDAP Bind Time is very slow ($($PerfMetrics.LdapBindTimeMs) ms). Clients experiencing login lag."
    }
    elseif ($PerfMetrics.LdapBindTimeMs -ge $script:Thresholds.LdapBindTimeWarningMs) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: LDAP Bind Time is high ($($PerfMetrics.LdapBindTimeMs) ms)."
    }

    # 6. DS Threads
    if ($PerfMetrics.DsThreadsInUse -ge $script:Thresholds.DsThreadsCritical) {
        $status = 'Critical'
        $findings += "CRITICAL: DS Threads in Use ($($PerfMetrics.DsThreadsInUse)) near exhaustion. Queue stalling imminent."
    }
    elseif ($PerfMetrics.DsThreadsInUse -ge $script:Thresholds.DsThreadsWarning) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: Elevated DS Threads in Use ($($PerfMetrics.DsThreadsInUse))."
    }

    # 7. Netlogon MaxConcurrentApi
    if ($PerfMetrics.NetlogonSemaphoreTimeouts -ge $script:Thresholds.NetlogonTimeoutsCritical) {
        $status = 'Critical'
        $findings += "CRITICAL: Netlogon Semaphore Timeouts detected ($($PerfMetrics.NetlogonSemaphoreTimeouts)). MaxConcurrentApi bottleneck actively dropping authentications!"
    }
    elseif ($PerfMetrics.NetlogonSemaphoreWaiters -ge $script:Thresholds.NetlogonWaitersWarning) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: Netlogon Semaphore Waiters queueing ($($PerfMetrics.NetlogonSemaphoreWaiters)). NTLM authentication bottleneck forming."
    }

    # 8. Events: Failed Logons
    if ($EventActivity -and $EventActivity.FailedLogonCount -ge $script:Thresholds.FailedLogonsCriticalHr) {
        $status = 'Critical'
        $findings += "CRITICAL: Massive volume of failed logons ($($EventActivity.FailedLogonCount) in window). Potential credential attack."
    }
    elseif ($EventActivity -and $EventActivity.FailedLogonCount -ge $script:Thresholds.FailedLogonsWarningHr) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: High number of failed logons ($($EventActivity.FailedLogonCount) in window)."
    }

    # 9. Events: Expensive LDAP queries
    if ($EventActivity -and $EventActivity.ExpensiveLdapQueriesCount -gt 20) {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $findings += "WARNING: High frequency of expensive/inefficient LDAP queries ($($EventActivity.ExpensiveLdapQueriesCount) events). Check top talkers."
    }

    # 10. Replication
    if ($ReplicationHealth -and $ReplicationHealth.ReplicationFailures -gt 0) {
        $status = 'Critical'
        $findings += "CRITICAL: Active Directory replication failures detected ($($ReplicationHealth.ReplicationFailures) partner failures)."
    }
    elseif ($ReplicationHealth -and $ReplicationHealth.ReplicationStatus -eq 'Warning') {
        if ($status -ne 'Critical') { $status = 'Warning' }
        $detail = if ($ReplicationHealth.CheckErrorMessage) { " Check error: $($ReplicationHealth.CheckErrorMessage)" } else { ' Inbound partners report consecutive failures.' }
        $findings += "WARNING: Active Directory replication health is degraded.$detail"
    }

    # 11. Counter coverage. Metrics that could not be read are 0 and would
    # otherwise pass every threshold, so say so instead of reporting Healthy.
    if (-not $PerfMetrics.CountersAvailable) {
        if ($status -eq 'Healthy') { $status = 'Unknown' }
        $findings += "WARNING: Performance counters could not be read, so CPU, memory, disk, LDAP and KDC load were NOT evaluated. $($PerfMetrics.CounterErrorMessage)"
    }
    elseif (@($PerfMetrics.MissingCounters).Count -gt 0) {
        if ($status -eq 'Healthy') { $status = 'Warning' }
        $findings += "WARNING: $(@($PerfMetrics.MissingCounters).Count) performance counter(s) were unavailable and not evaluated: $(@($PerfMetrics.MissingCounters) -join '; ')"
    }

    if ($findings.Count -eq 0) {
        $findings += "All tracked metrics operate within healthy nominal thresholds."
    }

    return [PSCustomObject]@{
        Status   = $status
        Findings = $findings
    }
}

# -----------------------------------------------------------------------------
# Helper: Formatted Console Output
# -----------------------------------------------------------------------------
function Show-DCConsoleSummary {
    param (
        [psobject]$ReportData,
        [int]$Hours
    )

    $dc = $ReportData.TargetDC
    $status = $ReportData.Evaluation.Status
    $statusColor = switch ($status) {
        'Healthy'  { 'Green' }
        'Warning'  { 'Yellow' }
        'Critical' { 'Red' }
        'Unknown'  { 'Gray' }
        default    { 'White' }
    }

    Write-Host "`n================================================================================" -ForegroundColor Cyan
    Write-Host " DOMAIN CONTROLLER LOAD & ACTIVITY: $dc " -ForegroundColor White -NoNewline
    Write-Host "[$status]" -ForegroundColor $statusColor
    Write-Host " Timestamp: $($ReportData.PerfMetrics.CollectionTimestamp)" -ForegroundColor DarkGray
    Write-Host "================================================================================" -ForegroundColor Cyan

    # 1. Performance Overview
    $pm = $ReportData.PerfMetrics
    Write-Host "`n[1] CPU & Memory Resources" -ForegroundColor Yellow
    Write-Host "  - Total CPU Usage:         $($pm.TotalCpuPercent) %"
    Write-Host "  - LSASS.exe CPU:           $($pm.LsassCpuPercent) %"
    Write-Host "  - Available Memory:        $($pm.AvailableMemoryMB) MB"
    Write-Host "  - LSASS Working Set:       $($pm.LsassWorkingSetMB) MB"

    Write-Host "`n[2] Disk Latency (AD Database / NTDS.dit)" -ForegroundColor Yellow
    $readMs  = [math]::Round($pm.DiskReadLatencySec * 1000, 2)
    $writeMs = [math]::Round($pm.DiskWriteLatencySec * 1000, 2)
    Write-Host "  - Avg Read Latency:        $readMs ms"
    Write-Host "  - Avg Write Latency:       $writeMs ms"
    Write-Host "  - Disk Queue Length:       $($pm.DiskQueueLength)"

    Write-Host "`n[3] Directory Services & LDAP Engine" -ForegroundColor Yellow
    Write-Host "  - Active Client Sessions:  $($pm.LdapClientSessions)"
    Write-Host "  - LDAP Searches/sec:       $($pm.LdapSearchesPerSec)"
    Write-Host "  - LDAP Writes/sec:         $($pm.LdapWritesPerSec)"
    Write-Host "  - LDAP Bind Time:          $($pm.LdapBindTimeMs) ms"
    Write-Host "  - DS Threads in Use:       $($pm.DsThreadsInUse)"

    Write-Host "`n[4] Authentication Subsystem Load" -ForegroundColor Yellow
    Write-Host "  - Kerberos AS Requests/s:  $($pm.KdcAsRequestsPerSec)"
    Write-Host "  - Kerberos TGS Requests/s: $($pm.KdcTgsRequestsPerSec)"
    Write-Host "  - Netlogon Waiters:        $($pm.NetlogonSemaphoreWaiters)"
    Write-Host "  - Netlogon Timeouts:       $($pm.NetlogonSemaphoreTimeouts)"

    # 2. Activity & Security Logs
    if ($ReportData.EventActivity) {
        $ea = $ReportData.EventActivity
        Write-Host "`n[5] Event Telemetry (Past $Hours Hour(s))" -ForegroundColor Yellow
        Write-Host "  - Expensive LDAP Queries:  $($ea.ExpensiveLdapQueriesCount) (Event 1644)"
        Write-Host "  - Failed Logons:           $($ea.FailedLogonCount) (Event 4625)"
        Write-Host "  - NTLM Validations:        $($ea.NtlmValidationCount) (Event 4776)"
        Write-Host "  - Kerb Pre-auth Failures:  $($ea.KerberosPreAuthFailuresCount) (Event 4771)"

        if ($ea.TopLdapClientIPs -and $ea.TopLdapClientIPs.Count -gt 0) {
            Write-Host "`n  Top LDAP Query Sources (Event 1644):" -ForegroundColor Magenta
            foreach ($item in $ea.TopLdapClientIPs) {
                Write-Host "    - $($item.ClientIP.PadRight(25)) : $($item.QueryCount) queries"
            }
        }

        if ($ea.TopFailedLogonIPs -and $ea.TopFailedLogonIPs.Count -gt 0) {
            Write-Host "`n  Top Failed Logon Source IPs (Event 4625):" -ForegroundColor Red
            foreach ($item in $ea.TopFailedLogonIPs) {
                Write-Host "    - $($item.SourceIP.PadRight(25)) : $($item.FailureCount) failures"
            }
        }
    }

    # 3. Replication Health
    if ($ReportData.ReplicationHealth) {
        $rh = $ReportData.ReplicationHealth
        Write-Host "`n[6] Active Directory Replication" -ForegroundColor Yellow
        Write-Host "  - Replication Status:      $($rh.ReplicationStatus)"
        Write-Host "  - Replication Failures:    $($rh.ReplicationFailures)"
        Write-Host "  - Inbound Partners:        $($rh.PartnerCount)"
    }

    # 4. Diagnostic Findings & Recommendations
    Write-Host "`n[7] Diagnostic Findings & Recommendations" -ForegroundColor Yellow
    foreach ($f in $ReportData.Evaluation.Findings) {
        if ($f -match '^CRITICAL:') {
            Write-Host "  [!] $f" -ForegroundColor Red
        }
        elseif ($f -match '^WARNING:') {
            Write-Host "  [*] $f" -ForegroundColor Yellow
        }
        else {
            Write-Host "  [+] $f" -ForegroundColor Green
        }
    }
    Write-Host "================================================================================`n" -ForegroundColor Cyan
}

# -----------------------------------------------------------------------------
# Helper: Standalone HTML Report Generation
# -----------------------------------------------------------------------------
function Export-DCHtmlReport {
    param (
        [array]$AllReports,
        [string]$FilePath
    )

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Active Directory Domain Controller Load & Activity Report</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
        h1, h2, h3 { color: #f8fafc; margin-top: 0; }
        .header { background: #1e293b; padding: 24px; border-radius: 8px; margin-bottom: 24px; border-left: 6px solid #38bdf8; }
        .card { background: #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 24px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.3); }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin: 16px 0; }
        .kpi { background: #0f172a; padding: 16px; border-radius: 6px; border: 1px solid #334155; }
        .kpi-title { font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 6px; }
        .kpi-val { font-size: 1.5rem; font-weight: bold; color: #38bdf8; }
        .badge { display: inline-block; padding: 4px 10px; border-radius: 9999px; font-size: 0.8rem; font-weight: bold; }
        .badge-Healthy { background: #166534; color: #86efac; }
        .badge-Warning { background: #854d0e; color: #fef08a; }
        .badge-Critical { background: #991b1b; color: #fca5a5; }
        .badge-Unknown { background: #334155; color: #cbd5e1; }
        table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.9rem; }
        th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid #334155; }
        th { background: #0f172a; color: #94a3b8; }
        tr:hover { background: #283548; }
        .finding-item { padding: 8px 12px; margin-bottom: 6px; border-radius: 4px; font-size: 0.9rem; }
        .finding-CRITICAL { background: #450a0a; border-left: 4px solid #ef4444; color: #fca5a5; }
        .finding-WARNING { background: #422006; border-left: 4px solid #f59e0b; color: #fef08a; }
        .finding-OK { background: #052e16; border-left: 4px solid #10b981; color: #86efac; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Active Directory Domain Controller Load & Telemetry Report</h1>
        <p style="color: #94a3b8; margin: 0;">Generated on $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") | Scanned Domain Controllers: $($AllReports.Count)</p>
    </div>
"@

    foreach ($rep in $AllReports) {
        $statusBadge = "<span class='badge badge-$($rep.Evaluation.Status)'>$($rep.Evaluation.Status)</span>"
        $pm = $rep.PerfMetrics
        $ea = $rep.EventActivity
        $rh = $rep.ReplicationHealth

        $readMs  = [math]::Round($pm.DiskReadLatencySec * 1000, 2)
        $writeMs = [math]::Round($pm.DiskWriteLatencySec * 1000, 2)
        $replState = if ($rh) { "$($rh.ReplicationStatus) ($($rh.ReplicationFailures) failures)" } else { "Not checked" }

        $html += @"
    <div class="card">
        <div style="display:flex; justify-content:space-between; align-items:center; border-bottom: 1px solid #334155; padding-bottom: 12px;">
            <h2>$($rep.TargetDC)</h2>
            <div>$statusBadge</div>
        </div>

        <div class="grid">
            <div class="kpi"><div class="kpi-title">Total CPU</div><div class="kpi-val">$($pm.TotalCpuPercent)%</div></div>
            <div class="kpi"><div class="kpi-title">LSASS CPU</div><div class="kpi-val">$($pm.LsassCpuPercent)%</div></div>
            <div class="kpi"><div class="kpi-title">Avail Memory</div><div class="kpi-val">$($pm.AvailableMemoryMB) MB</div></div>
            <div class="kpi"><div class="kpi-title">Disk Read / Write</div><div class="kpi-val">${readMs} / ${writeMs} ms</div></div>
            <div class="kpi"><div class="kpi-title">LDAP Bind Time</div><div class="kpi-val">$($pm.LdapBindTimeMs) ms</div></div>
            <div class="kpi"><div class="kpi-title">LDAP Searches/s</div><div class="kpi-val">$($pm.LdapSearchesPerSec)</div></div>
            <div class="kpi"><div class="kpi-title">KDC AS Req/s</div><div class="kpi-val">$($pm.KdcAsRequestsPerSec)</div></div>
            <div class="kpi"><div class="kpi-title">Netlogon Waiters</div><div class="kpi-val">$($pm.NetlogonSemaphoreWaiters)</div></div>
            <div class="kpi"><div class="kpi-title">Replication State</div><div class="kpi-val" style="font-size:1.1rem;">$replState</div></div>
        </div>

        <h3>Automated Diagnostic Findings</h3>
"@
        foreach ($f in $rep.Evaluation.Findings) {
            $fClass = if ($f -match '^CRITICAL:') { 'finding-CRITICAL' } elseif ($f -match '^WARNING:') { 'finding-WARNING' } else { 'finding-OK' }
            $html += "<div class='finding-item $fClass'>$f</div>"
        }

        if ($ea -and $ea.TopLdapClientIPs -and $ea.TopLdapClientIPs.Count -gt 0) {
            $html += "<h3>Top Expensive LDAP Query Clients (Event 1644)</h3><table><tr><th>Client IP</th><th>Query Count</th></tr>"
            foreach ($item in $ea.TopLdapClientIPs) {
                $html += "<tr><td>$($item.ClientIP)</td><td>$($item.QueryCount)</td></tr>"
            }
            $html += "</table>"
        }

        if ($ea -and $ea.TopFailedLogonIPs -and $ea.TopFailedLogonIPs.Count -gt 0) {
            $html += "<h3>Top Failed Logon Source IPs (Event 4625)</h3><table><tr><th>Source IP</th><th>Failure Count</th></tr>"
            foreach ($item in $ea.TopFailedLogonIPs) {
                $html += "<tr><td>$($item.SourceIP)</td><td>$($item.FailureCount)</td></tr>"
            }
            $html += "</table>"
        }

        $html += "</div>"
    }

    $html += @"
</body>
</html>
"@

    $html | Out-File -FilePath $FilePath -Encoding utf8
    Write-Host "[+] HTML Report saved successfully to $FilePath" -ForegroundColor Green
}

# -----------------------------------------------------------------------------
# Main Execution Pipeline
# -----------------------------------------------------------------------------
function Invoke-DCLoadAnalysisRun {
    param (
        [string[]]$Targets,
        [bool]$DiscoverAllDCs,
        [int]$IntervalSec,
        [int]$NumSamples,
        [int]$InspectHours,
        [int]$TopLimit,
        [bool]$NoEvents,
        [bool]$NoReplication,
        [string]$HtmlPath,
        [string]$JsonPath,
        [string]$CsvPath
    )

    $targetList = @()

    if ($DiscoverAllDCs) {
        Write-Host "[*] Discovering all Domain Controllers in domain..." -ForegroundColor Cyan
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $dcs = Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName
            $targetList = @($dcs)
            Write-Host "[+] Discovered $($targetList.Count) Domain Controller(s)." -ForegroundColor Green
        }
        catch {
            Write-Warning "Could not query Active Directory module. Falling back to local computer: $($_.Exception.Message)"
            $targetList = @($env:COMPUTERNAME)
        }
    }
    else {
        $targetList = $Targets
    }

    $allReports = @()

    foreach ($target in $targetList) {
        Write-Host "`n[*] Starting analysis for $target..." -ForegroundColor Cyan

        # Fast TCP connectivity check (LDAP 389)
        $isLocal = ($target -eq '.' -or $target -eq 'localhost' -or $target -eq $env:COMPUTERNAME -or $target -eq "$($env:COMPUTERNAME).$($env:USERDNSDOMAIN)")
        if (-not $isLocal) {
            $online = Test-TcpPortWithTimeout -Target $target -Port 389 -TimeoutMs 2000
            if (-not $online) {
                Write-Warning "Target $target is unreachable on LDAP port 389. Skipping."
                continue
            }
        }

        # 1. Performance Counters
        Write-Host "  [-] Sampling performance counters ($NumSamples samples @ ${IntervalSec}s)..." -ForegroundColor Gray
        $perfMetrics = Get-DCPerformanceMetrics -TargetDC $target -IntervalSec $IntervalSec -Samples $NumSamples

        # 2. Event Activity
        $eventActivity = $null
        if (-not $NoEvents) {
            Write-Host "  [-] Querying event logs (past $InspectHours hour(s))..." -ForegroundColor Gray
            $eventActivity = Get-DCEventActivity -TargetDC $target -Hours $InspectHours -Limit $TopLimit
        }

        # 3. Replication Health
        $repHealth = $null
        if (-not $NoReplication) {
            Write-Host "  [-] Checking AD replication status..." -ForegroundColor Gray
            $repHealth = Get-DCReplicationHealth -TargetDC $target
        }

        # 4. Evaluation
        $evaluation = Test-DCLoadHealth -PerfMetrics $perfMetrics -EventActivity $eventActivity -ReplicationHealth $repHealth

        $reportObj = [PSCustomObject]@{
            TargetDC          = $target
            Timestamp         = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            Evaluation        = $evaluation
            PerfMetrics       = $perfMetrics
            EventActivity     = $eventActivity
            ReplicationHealth = $repHealth
        }

        Show-DCConsoleSummary -ReportData $reportObj -Hours $InspectHours
        $allReports += $reportObj
    }

    # Exports
    if ($HtmlPath -and $allReports.Count -gt 0) {
        Export-DCHtmlReport -AllReports $allReports -FilePath $HtmlPath
    }

    if ($JsonPath -and $allReports.Count -gt 0) {
        $allReports | ConvertTo-Json -Depth 6 | Out-File -FilePath $JsonPath -Encoding utf8
        Write-Host "[+] JSON export saved to $JsonPath" -ForegroundColor Green
    }

    if ($CsvPath -and $allReports.Count -gt 0) {
        $flatList = foreach ($r in $allReports) {
            $p = $r.PerfMetrics
            [PSCustomObject]@{
                TargetDC               = $r.TargetDC
                Timestamp              = $r.Timestamp
                Status                 = $r.Evaluation.Status
                TotalCpuPercent        = $p.TotalCpuPercent
                LsassCpuPercent        = $p.LsassCpuPercent
                AvailableMemoryMB      = $p.AvailableMemoryMB
                DiskReadLatencySec     = $p.DiskReadLatencySec
                DiskWriteLatencySec    = $p.DiskWriteLatencySec
                LdapClientSessions     = $p.LdapClientSessions
                LdapSearchesPerSec     = $p.LdapSearchesPerSec
                LdapBindTimeMs         = $p.LdapBindTimeMs
                DsThreadsInUse         = $p.DsThreadsInUse
                KdcAsRequestsPerSec    = $p.KdcAsRequestsPerSec
                NetlogonWaiters        = $p.NetlogonSemaphoreWaiters
                NetlogonTimeouts       = $p.NetlogonSemaphoreTimeouts
                ExpensiveQueriesCount  = if ($r.EventActivity) { $r.EventActivity.ExpensiveLdapQueriesCount } else { 0 }
                FailedLogonCount       = if ($r.EventActivity) { $r.EventActivity.FailedLogonCount } else { 0 }
            }
        }
        $flatList | Export-Csv -Path $CsvPath @csvTypeInfo -Encoding utf8
        Write-Host "[+] CSV export saved to $CsvPath" -ForegroundColor Green
    }

    return $allReports
}

# -----------------------------------------------------------------------------
# Script Entry Point (Single Shot vs Continuous)
# -----------------------------------------------------------------------------
$runParams = @{
    Targets         = $ComputerName
    DiscoverAllDCs  = [bool]$AllDomainControllers
    IntervalSec     = $SampleIntervalSeconds
    NumSamples      = $SampleCount
    InspectHours    = $HoursToInspect
    TopLimit        = $TopTalkerLimit
    NoEvents        = [bool]$SkipEventAnalysis
    NoReplication   = [bool]$SkipReplicationCheck
    HtmlPath        = $ExportHtml
    JsonPath        = $ExportJson
    CsvPath         = $ExportCsv
}

if ($Continuous) {
    Write-Host "Entering continuous monitoring mode. Press Ctrl+C to terminate.`n" -ForegroundColor Cyan
    try {
        while ($true) {
            $null = Invoke-DCLoadAnalysisRun @runParams
            Start-Sleep -Seconds $SampleIntervalSeconds
        }
    }
    catch {
        Write-Host "`nContinuous monitoring stopped." -ForegroundColor Yellow
    }
}
else {
    $results = Invoke-DCLoadAnalysisRun @runParams
    # Output to pipeline for downstream chaining
    $results
}
