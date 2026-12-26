<#
.SYNOPSIS
    Reports the health and sync status of an Entra Connect (Azure AD Connect) server.

.DESCRIPTION
    Connects to the local or a remote Entra Connect server and collects:

    - Last sync cycle time and result (delta / initial / export)
    - Connector export/import error counts per connector
    - Password hash sync status
    - Staging mode state
    - Auto-upgrade setting
    - Pending export objects (adds, updates, deletes) per connector

    Outputs a summary to the console and optionally exports a CSV.
    Requires the ADSync module installed on the Entra Connect server.

.PARAMETER ComputerName
    Name of the Entra Connect server. Defaults to the local machine.

.PARAMETER ExportPath
    Optional path to export connector results as CSV.
    Example: "C:\temp\EntraConnectStatus.csv"

.EXAMPLE
    .\Get-EntraConnectSyncStatus.ps1
    Runs against the local machine (must be executed on the Entra Connect server).

.EXAMPLE
    .\Get-EntraConnectSyncStatus.ps1 -ComputerName "AADCONN01" -ExportPath "C:\temp\sync.csv"
    Runs against a remote Entra Connect server and exports connector stats.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Version:  1.1
    Requires: ADSync PowerShell module (installed with Entra Connect),
              run as local Administrator or ADSyncAdmins group member

    Read-only. Makes no changes to Entra Connect or Entra ID.

    WinRM: not used when run locally on the Entra Connect server (the
    recommended way). -ComputerName for a remote server uses Invoke-Command,
    which REQUIRES WinRM (TCP 5985/5986) to that server. There is no
    WMI/DCOM alternative because the ADSync cmdlets only run on the
    Entra Connect server itself.

    Version 1.1 changes (2026-11-28):
    - PowerShell 7: ADSync has no native PowerShell 7 build. Under
      PowerShell 7 the module is imported with -UseWindowsPowerShell (the
      compatibility layer) and the collection block runs inside that
      session (see the PowerShell 7 entry below). Verified on 7.7 with
      output identical to 5.1.
    - The empty catch around the password-sync lookup now records the
      error. It reports "Unknown" plus a warning instead of a silent
      "N/A" when the lookup fails.
    - Documented the WinRM requirement of the remote (-ComputerName) mode.
    - Bug fix (found by running against Entra Connect 2.6.3.0): most fields
      were read from properties that do not exist, so Version, Sync
      Enabled, Auto-Upgrade, Last Successful Sync and every connector count
      came back blank, and blank error counts were reported as "All
      connectors report zero sync errors" even while the AD connector's
      last export had failed. Now:
        Version            -> ServerConfigurationVersion (falls back to the
                              old SynchronizationVersion name)
        Sync Enabled       -> Get-ADSyncScheduler .SyncCycleEnabled
        Auto-Upgrade       -> Get-ADSyncAutoUpgrade (returns the state itself)
        Last Successful Sync, ExportErrors, ImportErrors
                           -> Get-ADSyncRunProfileResult / Get-ADSyncRunStepResult
                              (newest export ExportFailure, newest import
                              StageFailure)
        PendingExport*     -> Get-ADSyncConnectorStatistics ExportAdds /
                              ExportUpdates / ExportDeletes
    - PowerShell 7 (verified on 7.7): run locally, the whole collection
      block now executes inside the Windows PowerShell compatibility
      session (a local powershell.exe child process, not WinRM). Before,
      the nested (Get-ADSyncGlobalSettings).Parameters collection came back
      deserialized and the version was blank. Output now matches 5.1.
    - New connector columns appended: LastRunProfile, LastRunResult,
      LastRunStartUtc. A connector whose latest run is not "success" is
      flagged; missing history is reported as UNKNOWN, not as zero.
#>

param (
    [string]$ComputerName = $env:COMPUTERNAME,
    [string]$ExportPath   = ""
)

# Windows PowerShell 5.1 needs -NoTypeInformation to keep '#TYPE' lines out of CSV
# files. PowerShell 7 never writes them, and 7.7+ warns that the switch is
# obsolete, so it is only passed on 5.1 (splatted into each Export-Csv call).
$csvTypeInfo = if ($PSVersionTable.PSVersion.Major -lt 6) { @{ NoTypeInformation = $true } } else { @{} }

# ============ HELPERS ============

function Write-Header {
    param([string]$Title)
    Write-Host "`n===== $Title =====" -ForegroundColor Cyan
}

function Write-StatusLine {
    param([string]$Label, $Value, [string]$OkValue = "")
    $color = if ($OkValue -and $Value -ne $OkValue) { 'Yellow' } else { 'White' }
    Write-Host ("  {0,-40} {1}" -f $Label, $Value) -ForegroundColor $color
}

# ============ REMOTE OR LOCAL EXECUTION ============

$isRemote = $ComputerName -ne $env:COMPUTERNAME

$syncScript = {
    $ErrorActionPreference = 'Stop'

    if (-not (Get-Module -ListAvailable -Name ADSync)) {
        throw "ADSync module not found. Run this script on the Entra Connect server."
    }
    # ADSync is a Windows PowerShell (.NET Framework) module. In PowerShell 7
    # load it explicitly through the Windows PowerShell compatibility layer.
    if ($PSVersionTable.PSEdition -eq 'Core') {
        Import-Module ADSync -UseWindowsPowerShell -WarningAction SilentlyContinue
    } else {
        Import-Module ADSync
    }

    # -- Global sync state --
    $scheduler   = Get-ADSyncScheduler
    # The parameter name differs between Entra Connect builds; take the
    # first one present. (2.x exposes ServerConfigurationVersion.)
    $globalParams = @((Get-ADSyncGlobalSettings).Parameters)
    $version = $null
    foreach ($versionParam in @('Microsoft.Synchronize.ServerConfigurationVersion', 'Microsoft.Synchronize.SynchronizationVersion')) {
        $match = $globalParams | Where-Object Name -eq $versionParam | Select-Object -First 1
        if ($match -and $match.Value) { $version = $match.Value; break }
    }

    # -- Recent run history (newest first). Error counts live here, not in
    #    Get-ADSyncConnectorStatistics, which only reports pending changes. --
    $runHistory = @()
    if (Get-Command -Name Get-ADSyncRunProfileResult -ErrorAction SilentlyContinue) {
        $runHistory = @(Get-ADSyncRunProfileResult -NumberRequested 50 | Sort-Object StartDate -Descending)
    }

    function Get-LatestRunStepCounter {
        # Sums one counter over the steps of the newest run whose profile
        # name matches, for one connector. $null means "no such run found".
        param($History, [string]$Connector, [string]$ProfilePattern, [string]$Counter)
        $run = $History | Where-Object { $_.ConnectorName -eq $Connector -and $_.RunProfileName -match $ProfilePattern } | Select-Object -First 1
        if (-not $run) { return $null }
        $steps = @(Get-ADSyncRunStepResult -RunHistoryId $run.RunHistoryId)
        return [int](($steps | Measure-Object -Property $Counter -Sum).Sum)
    }

    # -- Connector summary --
    $connectors = Get-ADSyncConnector | ForEach-Object {
        $connectorName = $_.Name
        $stats = Get-ADSyncConnectorStatistics -ConnectorName $connectorName
        $lastRun = $runHistory | Where-Object ConnectorName -eq $connectorName | Select-Object -First 1

        [PSCustomObject]@{
            ConnectorName       = $connectorName
            Type                = $_.Type
            ExportErrors        = Get-LatestRunStepCounter -History $runHistory -Connector $connectorName -ProfilePattern 'Export' -Counter 'ExportFailure'
            ImportErrors        = Get-LatestRunStepCounter -History $runHistory -Connector $connectorName -ProfilePattern 'Import' -Counter 'StageFailure'
            # ExportAdds/Updates/Deletes in the connector statistics are the
            # changes staged and waiting to be exported.
            PendingExportAdd    = $stats.ExportAdds
            PendingExportUpdate = $stats.ExportUpdates
            PendingExportDelete = $stats.ExportDeletes
            LastRunProfile      = if ($lastRun) { $lastRun.RunProfileName } else { $null }
            LastRunResult       = if ($lastRun) { $lastRun.Result } else { $null }
            LastRunStartUtc     = if ($lastRun) { $lastRun.StartDate } else { $null }
        }
    }

    $lastSuccessfulRun = $runHistory | Where-Object Result -eq 'success' | Select-Object -First 1

    # -- Password sync --
    $pwdSync = $null
    $pwdSyncError = $null
    try {
        $pwdSync = Get-ADSyncAADPasswordSyncConfiguration -SourceConnector (
            $connectors | Where-Object Type -eq 'AD' | Select-Object -First 1 -ExpandProperty ConnectorName
        )
    } catch {
        # Not fatal: the rest of the report is still useful. Record why.
        $pwdSyncError = $_.Exception.Message
    }

    [PSCustomObject]@{
        Version              = $version
        StagingModeEnabled   = $scheduler.StagingModeEnabled
        # Get-ADSyncAutoUpgrade returns the state enum itself (no .State).
        AutoUpgradeState     = [string](Get-ADSyncAutoUpgrade)
        SyncEnabled          = $scheduler.SyncCycleEnabled
        NextSyncCycle        = $scheduler.NextSyncCyclePolicyType
        SchedulerSuspended   = $scheduler.SchedulerSuspended
        # The scheduler has no last-run property; use run history (UTC).
        LastSuccessfulSync   = if ($lastSuccessfulRun) { "$($lastSuccessfulRun.StartDate) UTC ($($lastSuccessfulRun.ConnectorName): $($lastSuccessfulRun.RunProfileName))" } else { $null }
        NextSyncCycleUtc     = $scheduler.NextSyncCycleStartTimeInUTC
        PasswordSyncEnabled  = if ($pwdSync) { $pwdSync.Enabled } elseif ($pwdSyncError) { 'Unknown' } else { 'N/A' }
        PasswordSyncError    = $pwdSyncError
        Connectors           = $connectors
    }
}

# ============ EXECUTE ============

try {
    if ($isRemote) {
        Write-Host "Connecting to $ComputerName..." -ForegroundColor Cyan
        $result = Invoke-Command -ComputerName $ComputerName -ScriptBlock $syncScript
    } elseif ($PSVersionTable.PSEdition -eq 'Core') {
        # PowerShell 7: ADSync only runs in the Windows PowerShell
        # compatibility session (a local powershell.exe child process, not
        # WinRM). Its objects come back deserialized, and nested collections
        # such as (Get-ADSyncGlobalSettings).Parameters lose their Name/Value
        # pairs, so the version was blank. Run the whole collection block
        # INSIDE that session so it works on real ADSync objects, and only
        # the finished flat result crosses back.
        Import-Module ADSync -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop
        $compatSession = Get-PSSession -Name 'WinPSCompatSession' -ErrorAction Stop |
            Where-Object { $_.State -eq 'Opened' } | Select-Object -First 1
        if (-not $compatSession) { throw 'Windows PowerShell compatibility session for ADSync is not available.' }
        $result = Invoke-Command -Session $compatSession -ScriptBlock $syncScript
    } else {
        $result = & $syncScript
    }
} catch {
    Write-Error "Failed to retrieve Entra Connect status: $_"
    exit 1
}

# ============ OUTPUT ============

Write-Header "Entra Connect Global Status"
Write-StatusLine "Server"                 $ComputerName
Write-StatusLine "Entra Connect Version"  $result.Version
Write-StatusLine "Staging Mode"           $result.StagingModeEnabled   "False"
Write-StatusLine "Sync Enabled"           $result.SyncEnabled          "True"
Write-StatusLine "Scheduler Suspended"    $result.SchedulerSuspended   "False"
Write-StatusLine "Auto-Upgrade"           $result.AutoUpgradeState     "Enabled"
Write-StatusLine "Next Sync Policy"       $result.NextSyncCycle
Write-StatusLine "Last Successful Sync"   $result.LastSuccessfulSync
Write-StatusLine "Password Sync Enabled"  $result.PasswordSyncEnabled  "True"
if ($result.PasswordSyncError) {
    Write-Warning "Password hash sync state could not be read: $($result.PasswordSyncError)"
}

Write-Header "Connector Summary"

$result.Connectors | Format-Table -AutoSize `
    ConnectorName, Type, ExportErrors, ImportErrors,
    PendingExportAdd, PendingExportUpdate, PendingExportDelete,
    LastRunProfile, LastRunResult

# A connector counts as having errors if its latest export/import reported
# failures OR its latest run did not end in "success". Missing data is
# reported as unknown, never as zero.
$hasErrors = @($result.Connectors | Where-Object {
        $_.ExportErrors -gt 0 -or $_.ImportErrors -gt 0 -or ($_.LastRunResult -and $_.LastRunResult -ne 'success')
    })
$unknown = @($result.Connectors | Where-Object { $null -eq $_.ExportErrors -or $null -eq $_.ImportErrors -or -not $_.LastRunResult })
if ($hasErrors.Count -gt 0) {
    Write-Host "  ATTENTION: One or more connectors have sync errors." -ForegroundColor Red
    $hasErrors | Format-Table -AutoSize ConnectorName, ExportErrors, ImportErrors, LastRunProfile, LastRunResult, LastRunStartUtc
} elseif ($unknown.Count -gt 0) {
    Write-Host "  No errors found, but run history was not available for: $(($unknown.ConnectorName) -join ', '). Error state is UNKNOWN for those connectors." -ForegroundColor Yellow
} else {
    Write-Host "  All connectors report zero sync errors." -ForegroundColor Green
}

if ($result.StagingModeEnabled -eq $true) {
    Write-Host "`n  WARNING: Entra Connect is in STAGING MODE — no changes are being written to Azure AD." -ForegroundColor Yellow
}

# ============ EXPORT ============

if ($ExportPath -ne "") {
    $result.Connectors | Export-Csv @csvTypeInfo -Path $ExportPath
    Write-Host "`nConnector stats exported to $ExportPath" -ForegroundColor Green
}
