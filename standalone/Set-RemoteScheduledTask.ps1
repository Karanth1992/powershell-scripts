<#
.SYNOPSIS
    Interactively creates a Windows Scheduled Task on a remote computer that
    runs a PowerShell script.

.DESCRIPTION
    Prompts for a remote computer name, a local PowerShell script to run, and
    the task details (name, description, trigger, run level). It then:

    1. Checks that the remote computer answers ping.
    2. Copies the script to C:\Temp on the remote computer over SMB
       (\\<computer>\C$\Temp).
    3. Registers a scheduled task that runs the script as SYSTEM, using
       Windows PowerShell (powershell.exe) when it is present on the remote
       computer and PowerShell 7 (pwsh.exe) when it is not.

    This script MAKES CHANGES on the remote computer: it writes a file to
    C:\Temp and creates a scheduled task. Registration fails, rather than
    overwriting, if a task with the same name already exists. Run with
    -WhatIf to preview both steps.

.EXAMPLE
    .\Set-RemoteScheduledTask.ps1
    Prompts for all values, then copies the script and registers the task.

.EXAMPLE
    .\Set-RemoteScheduledTask.ps1 -WhatIf
    Prompts for all values and shows what would be copied and registered,
    without changing the remote computer.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Version:  2.0

    Requires:
    - Windows PowerShell 5.1 or PowerShell 7.x on Windows
    - ScheduledTasks module (built into Windows 8 / Server 2012 and later)
    - Local administrator rights on the remote computer

    Protocols and firewall access (WinRM is NOT used):
    - ICMP echo for the reachability check
    - SMB (TCP 445) to the C$ administrative share for the file copy
    - WMI/DCOM (RPC TCP 135 + dynamic RPC) for task registration, through a
      CIM session created with New-CimSessionOption -Protocol Dcom

    Output: console messages only. No report files are written locally.

    Version 2.0 changes (2026-11-28):
    - Bug fix: the task argument used \" to embed quotes. Backslash is not
      an escape character in PowerShell, so the argument became
      '-NoProfile -ExecutionPolicy Bypass -File \' and the script path was
      lost. The argument is now built with correctly escaped quotes.
    - Bug fix: the reachability check wrapped 'Test-Connection -Quiet' in
      try/catch, but -Quiet returns $false instead of throwing, so an
      unreachable computer was never detected. The result is now checked.
    - Bug fix: the weekly days answer ("Monday,Wednesday") was passed as
      one string, which does not convert to separate days. It is now split
      into a list of day names.
    - Removed WinRM: the file copy used New-PSSession / Copy-Item
      -ToSession, and New-CimSession used its WSMan default. The copy now
      uses the SMB admin share and the CIM session uses DCOM.
    - The task falls back to pwsh.exe when Windows PowerShell 5.1 is not
      on the remote computer, so it keeps working once 5.1 (deprecated)
      becomes an optional feature. While 5.1 is present, behaviour is unchanged.
    - Added this help header, Set-StrictMode, real -WhatIf support
      (ShouldProcess was declared but never called), CIM session clean-up,
      and fixed the dot-source check ($MyInvocation.InvocationName).
#>

[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest

function New-RemoteScheduledTask {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    # Prompt for remote computer name (or IP address)
    $ComputerName = Read-Host -Prompt "Enter the remote computer name (or IP address)"
    if ([string]::IsNullOrWhiteSpace($ComputerName)) {
        Write-Error "No computer name entered. Exiting."
        return
    }

    # Verify network connectivity to the target computer.
    # -Quiet returns $true/$false; it does not throw for an unreachable host.
    if (-not (Test-Connection -ComputerName $ComputerName -Count 1 -Quiet)) {
        Write-Error "Unable to reach $ComputerName (no ping reply). Exiting."
        return
    }

    # Prompt for the full path to the PowerShell script that will run on the remote machine
    $ScriptPath = Read-Host -Prompt "Enter the full path to the PowerShell script to execute on the remote machine"
    if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
        Write-Error "Script file not found at $ScriptPath. Exiting."
        return
    }

    # Remote destination, as seen locally on the remote computer and through SMB
    $scriptFileName   = [System.IO.Path]::GetFileName($ScriptPath)
    $RemoteScriptPath = Join-Path -Path 'C:\Temp' -ChildPath $scriptFileName
    $remoteShareDir   = "\\$ComputerName\C$\Temp"
    $remoteShareFile  = Join-Path -Path $remoteShareDir -ChildPath $scriptFileName

    # Prompt for a friendly name for the scheduled task
    $TaskName = Read-Host -Prompt "Enter a name for the scheduled task"
    if ([string]::IsNullOrWhiteSpace($TaskName)) {
        Write-Error "No task name entered. Exiting."
        return
    }

    # Optional: description for the task
    $TaskDescription = Read-Host -Prompt "Enter a description for the scheduled task (optional)"

    # Choose a trigger type (Daily, Weekly, At startup)
    $TriggerChoice = Read-Host -Prompt "Select trigger type: 1) Daily 2) Weekly 3) At startup"
    switch ($TriggerChoice) {
        '1' {
            $StartTime = Read-Host -Prompt "Enter start time (HH:mm) for daily trigger"
            $Trigger = New-ScheduledTaskTrigger -Daily -At $StartTime
        }
        '2' {
            $DaysOfWeekText = Read-Host -Prompt "Enter days of week (comma separated, e.g., Monday,Wednesday)"
            $DaysOfWeek = @($DaysOfWeekText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $StartTime = Read-Host -Prompt "Enter start time (HH:mm) for weekly trigger"
            $Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $DaysOfWeek -At $StartTime
        }
        '3' {
            $Trigger = New-ScheduledTaskTrigger -AtStartup
        }
        default {
            Write-Error "Invalid selection. Exiting."
            return
        }
    }

    # Choose whether the task runs with highest privileges
    $RunLevelChoice = Read-Host -Prompt "Run task with highest privileges? (Y/N)"
    if ($RunLevelChoice -match '^[Yy]') {
        $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    } else {
        $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Limited
    }

    # Keep Windows PowerShell while it exists on the remote computer, so
    # scripts written for 5.1 behave as before. Fall back to PowerShell 7
    # when 5.1 has been removed (deprecated; optional feature in future
    # Windows releases).
    $remoteWinPsShare = "\\$ComputerName\C$\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    $remotePwshShare  = "\\$ComputerName\C$\Program Files\PowerShell\7\pwsh.exe"
    $executable = if (Test-Path -LiteralPath $remoteWinPsShare -PathType Leaf) {
        'powershell.exe'
    } elseif (Test-Path -LiteralPath $remotePwshShare -PathType Leaf) {
        'C:\Program Files\PowerShell\7\pwsh.exe'
    } else {
        'powershell.exe'
    }
    Write-Verbose "Task will run with $executable"

    # Copy the script to the remote computer over SMB
    if ($PSCmdlet.ShouldProcess($remoteShareFile, "Copy $ScriptPath")) {
        try {
            New-Item -ItemType Directory -Path $remoteShareDir -Force -ErrorAction Stop | Out-Null
            Copy-Item -LiteralPath $ScriptPath -Destination $remoteShareFile -Force -ErrorAction Stop
            Write-Verbose "Copied script to ${ComputerName}:$RemoteScriptPath"
        } catch {
            Write-Error "Failed to copy script to $remoteShareFile (SMB / C$ share): $_"
            return
        }
    }

    # Build the action. Backtick-escaped quotes keep a path with spaces intact.
    $Action = New-ScheduledTaskAction -Execute $executable `
        -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$RemoteScriptPath`""

    # Assemble the full task definition
    $TaskDefinition = New-ScheduledTask -Action $Action -Trigger $Trigger -Principal $Principal -Description $TaskDescription

    # Register the task on the remote computer via a DCOM CIM session (no WinRM)
    if ($PSCmdlet.ShouldProcess("$ComputerName\$TaskName", "Register scheduled task running $executable $RemoteScriptPath")) {
        $cimSession = $null
        try {
            $cimSessionOption = New-CimSessionOption -Protocol Dcom
            $cimSession = New-CimSession -ComputerName $ComputerName -SessionOption $cimSessionOption -ErrorAction Stop
            Register-ScheduledTask -TaskName $TaskName -InputObject $TaskDefinition -CimSession $cimSession -ErrorAction Stop | Out-Null
            Write-Output "Scheduled task '$TaskName' successfully created on $ComputerName."
        } catch {
            Write-Error "Failed to register scheduled task on ${ComputerName}: $_"
        } finally {
            if ($cimSession) {
                Remove-CimSession -CimSession $cimSession
            }
        }
    }
}

# Execute the function when the script is run directly (not dot-sourced)
if ($MyInvocation.InvocationName -ne '.') {
    New-RemoteScheduledTask
}
