# PowerShell Interactive Remote Scheduled Task Creator
# ---------------------------------------------------
# This script prompts the user for a remote computer name, a local PowerShell script to run,
# and the necessary details to create a Windows Scheduled Task on that remote machine.
# It validates inputs, builds the task definition, and registers the task via a CIM session.

function New-RemoteScheduledTask {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    # Prompt for remote computer name (or IP address)
    $ComputerName = Read-Host -Prompt "Enter the remote computer name (or IP address)"

    # Verify network connectivity to the target computer
    try {
        Test-Connection -ComputerName $ComputerName -Count 1 -Quiet -ErrorAction Stop | Out-Null
    } catch {
        Write-Error "Unable to reach $ComputerName. Exiting."
        return
    }

    # Prompt for the full path to the PowerShell script that will run on the remote machine
    $ScriptPath = Read-Host -Prompt "Enter the full path to the PowerShell script to execute on the remote machine"
    if (-not (Test-Path $ScriptPath -PathType Leaf)) {
        Write-Error "Script file not found at $ScriptPath. Exiting."
        return
    }

    # Determine remote destination for the script
    $RemoteScriptPath = "C:\\Temp\\" + [IO.Path]::GetFileName($ScriptPath)

    # Create a PowerShell remoting session to copy the script
    try {
        $psSession = New-PSSession -ComputerName $ComputerName -ErrorAction Stop
    } catch {
        Write-Error "Failed to create PSSession to ${ComputerName}: $_"
        return
    }

    try {
        Copy-Item -Path $ScriptPath -Destination $RemoteScriptPath -ToSession $psSession -ErrorAction Stop
        Write-Verbose "Copied script to ${ComputerName}:$RemoteScriptPath"
    } catch {
        Write-Error "Failed to copy script to remote machine: $_"
        Remove-PSSession $psSession
        return
    }

    # Prompt for a friendly name for the scheduled task
    $TaskName = Read-Host -Prompt "Enter a name for the scheduled task"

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
            $DaysOfWeek = Read-Host -Prompt "Enter days of week (comma separated, e.g., Monday,Wednesday)"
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

    # Build the action that launches PowerShell and runs the provided script on the remote host
    # Build the action that launches PowerShell and runs the transferred script on the remote host
    $Action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File \"$RemoteScriptPath\""

    # Assemble the full task definition
    $TaskDefinition = New-ScheduledTask -Action $Action -Trigger $Trigger -Principal $Principal -Description $TaskDescription

    # Register the task on the remote computer via a CIM session
    try {
        Register-ScheduledTask -TaskName $TaskName -InputObject $TaskDefinition -CimSession (New-CimSession -ComputerName $ComputerName) -ErrorAction Stop
        Write-Output "Scheduled task '$TaskName' successfully created on $ComputerName."
        # Clean up the temporary PowerShell session
        if ($psSession) { Remove-PSSession $psSession }
    } catch {
        Write-Error "Failed to register scheduled task on ${ComputerName}: $_"
    }
}

# Execute the function when the script is run directly (not dot‑sourced)
if ($MyInvocation.CommandName -ne '.') {
    New-RemoteScheduledTask
}
