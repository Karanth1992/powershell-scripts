<#
.SYNOPSIS
    Deploys a performance baseline Data Collector Set across all domain controllers.

.DESCRIPTION
    Remotely creates and starts a logman Data Collector Set on every DC in the domain.
    Collects key performance counters including CPU, memory, disk, network, and NTDS/LDAP
    metrics at 5-minute intervals. Output is stored locally on each DC under
    C:\PerfLogs\DC_Baseline\ in a circular binary log capped at 500MB.

    Uses WMI Win32_Process.Create over a DCOM CIM session to execute commands
    remotely — no PSRemoting / WinRM required.
    Safe to re-run — warns if the collector already exists rather than erroring out.

    This script MAKES CHANGES on every domain controller: it creates a folder,
    creates a Data Collector Set, and starts it.

.EXAMPLE
    .\Enable-DCPerformanceBaseline.ps1
    Deploys the baseline collector to all DCs in the current domain.

.EXAMPLE
    .\Enable-DCPerformanceBaseline.ps1 -WhatIf
    Lists the DCs that would be configured without changing any of them.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Version:  1.1
    Requires: ActiveDirectory module, WMI/DCOM access to all DCs
              (RPC TCP 135 + dynamic RPC), run as Domain Admin or equivalent.
              WinRM is not used.
              Runs on Windows PowerShell 5.1 or PowerShell 7.x.

    Version 1.1 changes (2026-11-28):
    - PowerShell 7: replaced the [WMIClass] type accelerator (not available
      in PowerShell 6+) with Invoke-CimMethod over an explicit DCOM CIM
      session, so WinRM is still not needed.
    - Bug fix: the logman create command was a here-string with PowerShell
      backtick line continuations. Inside a single-quoted here-string those
      backticks and line breaks were passed literally to the remote command
      line, so the Data Collector Set was not created as intended. The
      command is now built as one line.
    - Bug fix: Win32_Process.Create returns as soon as the process starts,
      so 'logman start' could run before 'logman create' had finished.
      Each step now waits (up to 60 seconds) for its remote process to exit.
    - The folder is now created with cmd.exe instead of a remote
      powershell.exe call, so the script no longer depends on Windows
      PowerShell 5.1 being installed on the DCs (5.1 is deprecated and
      becomes an optional Feature on Demand in future Windows releases).
    - ReturnValue 0 means the remote command was launched. Win32_Process
      cannot report logman's own exit code; verify with
      'logman query DC_Baseline_Monitoring -s <DC>' if a step warns.
    - Added -WhatIf / -Confirm support (one ShouldProcess prompt per DC).
#>

[CmdletBinding(SupportsShouldProcess)]
param()

Import-Module ActiveDirectory

$counterPaths = @(
    '"\Processor(_Total)\% Processor Time"'
    '"\Memory\Available MBytes"'
    '"\Memory\Pages/sec"'
    '"\LogicalDisk(_Total)\% Free Space"'
    '"\PhysicalDisk(_Total)\Disk Reads/sec"'
    '"\PhysicalDisk(_Total)\Disk Writes/sec"'
    '"\Network Interface(*)\Bytes Total/sec"'
    '"\NTDS\LDAP Searches/sec"'
    '"\NTDS\DS Directory Reads/sec"'
    '"\NTDS\DS Directory Writes/sec"'
)

$logmanCreate = (@(
    'logman create counter DC_Baseline_Monitoring'
    '-c'
    ($counterPaths -join ' ')
    '-si 00:05:00'
    '-o "C:\PerfLogs\DC_Baseline\DC_Baseline_Monitoring"'
    '-f bincirc'
    '-max 500'
    '-v mmddhhmm'
    '-cnf 01:00:00'
) -join ' ')

$logmanStart   = 'logman start DC_Baseline_Monitoring'
$prepareFolder = 'cmd.exe /c if not exist "C:\PerfLogs\DC_Baseline" mkdir "C:\PerfLogs\DC_Baseline"'

function Invoke-RemoteCommandLine {
    <#
    .SYNOPSIS
        Starts a command line on a remote computer with Win32_Process.Create
        and waits for that process to exit, up to a timeout.
    #>
    param(
        [Microsoft.Management.Infrastructure.CimSession]$CimSession,
        [string]$CommandLine,
        [int]$TimeoutSeconds = 60
    )

    $result = Invoke-CimMethod -CimSession $CimSession -ClassName Win32_Process -MethodName Create `
        -Arguments @{ CommandLine = $CommandLine } -ErrorAction Stop

    if ($result.ReturnValue -eq 0) {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        do {
            Start-Sleep -Milliseconds 500
            $running = Get-CimInstance -CimSession $CimSession -ClassName Win32_Process `
                -Filter "ProcessId=$($result.ProcessId)" -ErrorAction Stop
        } while ($running -and (Get-Date) -lt $deadline)

        if ($running) {
            Write-Warning "  Remote process $($result.ProcessId) still running after $TimeoutSeconds seconds: $CommandLine"
        }
    }

    return $result
}

$DomainControllers = Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName

foreach ($DC in $DomainControllers) {
    if (-not $PSCmdlet.ShouldProcess($DC, 'Create folder, create and start Data Collector Set DC_Baseline_Monitoring')) {
        continue
    }

    Write-Host "`nConfiguring $DC..." -ForegroundColor Cyan

    $cimSession = $null
    try {
        $cimSessionOption = New-CimSessionOption -Protocol Dcom
        $cimSession = New-CimSession -ComputerName $DC -SessionOption $cimSessionOption -ErrorAction Stop

        # Step 1 — ensure log folder exists
        $result = Invoke-RemoteCommandLine -CimSession $cimSession -CommandLine $prepareFolder
        if ($result.ReturnValue -eq 0) {
            Write-Host "  [OK] Log folder verified on $DC"
        }
        else {
            Write-Warning "  [WARN] Could not verify log folder on $DC (ReturnValue: $($result.ReturnValue))"
        }

        # Step 2 — create the Data Collector Set
        $result = Invoke-RemoteCommandLine -CimSession $cimSession -CommandLine $logmanCreate
        if ($result.ReturnValue -eq 0) {
            Write-Host "  [OK] Data Collector Set create command ran on $DC"
        }
        else {
            Write-Warning "  [WARN] Collector may already exist on $DC (ReturnValue: $($result.ReturnValue))"
        }

        # Step 3 — start the Data Collector Set
        $result = Invoke-RemoteCommandLine -CimSession $cimSession -CommandLine $logmanStart
        if ($result.ReturnValue -eq 0) {
            Write-Host "  [OK] Data Collector Set start command ran on $DC"
        }
        else {
            Write-Warning "  [WARN] Collector may already be running on $DC (ReturnValue: $($result.ReturnValue))"
        }
    }
    catch {
        Write-Error "Failed to contact $DC : $_"
    }
    finally {
        if ($cimSession) {
            Remove-CimSession -CimSession $cimSession
        }
    }
}

Write-Host "`nDone. Review warnings above for any DCs that need attention." -ForegroundColor Cyan
