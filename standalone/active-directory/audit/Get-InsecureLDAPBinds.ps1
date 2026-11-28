<#
.SYNOPSIS
    Detects insecure LDAP binds across all domain controllers.

.DESCRIPTION
    Queries Event ID 2889 from the Directory Service log on every
    domain controller in the domain. Reports unsigned and simple LDAP
    binds which are a security risk and should be remediated before
    enforcing LDAP signing via Group Policy.

    Performs ping and RPC port 135 connectivity checks before querying
    each DC to avoid hanging on unreachable hosts.

    Output is saved as a dated CSV to D:\LDAP\ by default.

.PARAMETER Hours
    How many hours back to search for events. Defaults to 24.

.EXAMPLE
    .\Get-InsecureLDAPBinds.ps1
    Checks the last 24 hours across all DCs.

.EXAMPLE
    .\Get-InsecureLDAPBinds.ps1 -Hours 72
    Checks the last 72 hours across all DCs.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Version:  1.1
    Requires: ActiveDirectory module, WMI/DCOM access to all DCs
              (RPC TCP 135 + dynamic RPC), run as Domain Admin or
              equivalent. WinRM is not used.
              Runs on Windows PowerShell 5.1 or PowerShell 7.x.

    Version 1.1 changes (2026-11-28, PowerShell 7 compatibility):
    - Replaced Get-WmiObject (removed in PowerShell 6+) with
      Get-CimInstance over an explicit DCOM CIM session, so no WinRM
      dependency was introduced. The session is closed per DC.
    - TimeGenerated is now compared directly; CIM returns it as
      [datetime], so ManagementDateTimeConverter is no longer used.
#>

Param (
    [Parameter(Mandatory=$false, Position=0)]
    [Int]$Hours = 24
)

# Windows PowerShell 5.1 needs -NoTypeInformation to keep '#TYPE' lines out of CSV
# files. PowerShell 7 never writes them, and 7.7+ warns that the switch is
# obsolete, so it is only passed on 5.1 (splatted into each Export-Csv call).
$csvTypeInfo = if ($PSVersionTable.PSVersion.Major -lt 6) { @{ NoTypeInformation = $true } } else { @{} }

Import-Module ActiveDirectory

function Test-TcpPortWithTimeout {
    param (
        [string]$ComputerName,
        [int]$Port = 135,
        [int]$TimeoutSeconds = 15
    )
    try {
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $iar = $tcpClient.BeginConnect($ComputerName, $Port, $null, $null)
        $wait = $iar.AsyncWaitHandle.WaitOne($TimeoutSeconds * 1000, $false)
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

$outputDir  = "D:\LDAP"
$dateString = Get-Date -Format "yyyy-MM-dd"
$since      = (Get-Date).AddHours(-$Hours)

if (-not (Test-Path -Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir | Out-Null
}

$DomainControllers    = Get-ADDomainController -Filter *
$AllInsecureLDAPBinds = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($DC in $DomainControllers) {
    $ComputerName = $DC.HostName
    Write-Host "Checking connectivity to $ComputerName..."

    if (-not (Test-Connection -ComputerName $ComputerName -Count 1 -Quiet -ErrorAction SilentlyContinue)) {
        Write-Warning "$ComputerName is not responding to ping. Skipping."
        continue
    }

    if (-not (Test-TcpPortWithTimeout -ComputerName $ComputerName -Port 135 -TimeoutSeconds 15)) {
        Write-Warning "Cannot connect to RPC port 135 on $ComputerName. Skipping."
        continue
    }

    Write-Host "Connectivity OK for $ComputerName. Querying event logs via WMI..."

    # CIM over an explicit DCOM session: works in Windows PowerShell 5.1 and
    # PowerShell 7 (Get-WmiObject does not exist in 7) and does not use WinRM.
    $cimSession = $null
    try {
        $cimSessionOption = New-CimSessionOption -Protocol Dcom
        $cimSession = New-CimSession -ComputerName $ComputerName -SessionOption $cimSessionOption -ErrorAction Stop

        $wmiQuery = "SELECT * FROM Win32_NTLogEvent WHERE Logfile='Directory Service' AND EventCode=2889"
        $Events   = Get-CimInstance -CimSession $cimSession -Query $wmiQuery -ErrorAction Stop

        # CIM returns TimeGenerated as [datetime] already, so the old
        # ManagementDateTimeConverter conversion is no longer needed.
        $FilteredEvents = $Events | Where-Object { $_.TimeGenerated -ge $since }
    }
    catch {
        Write-Warning "WMI/DCOM query failed for $ComputerName : $_"
        continue
    }
    finally {
        if ($cimSession) {
            Remove-CimSession -CimSession $cimSession
        }
    }

    foreach ($LdapEvent in $FilteredEvents) {
        $Client      = $LdapEvent.InsertionStrings[0]
        $User        = $LdapEvent.InsertionStrings[1]
        $BindTypeRaw = $LdapEvent.InsertionStrings[2]

        $IPAddress = $null
        $Port      = $null

        if ($Client -and $Client.LastIndexOf(":") -gt 0) {
            $IPAddress = $Client.Substring(0, $Client.LastIndexOf(":"))
            $Port      = $Client.Substring($Client.LastIndexOf(":") + 1)
        }

        $BindType = switch ($BindTypeRaw) {
            "0"     { "Unsigned" }
            "1"     { "Simple"   }
            default { "Unknown"  }
        }

        $ClientName = $null
        if ($IPAddress) {
            try {
                $ClientName = ([System.Net.Dns]::GetHostEntry($IPAddress)).HostName
            }
            catch {
                $ClientName = $null
            }
        }

        $AllInsecureLDAPBinds.Add([PSCustomObject]@{
            DCName     = $ComputerName
            ClientName = $ClientName
            IPAddress  = $IPAddress
            Port       = $Port
            User       = $User
            BindType   = $BindType
        })
    }

    Write-Host "Events collected from $ComputerName."
}

$outputFile = Join-Path $outputDir "InsecureLDAPBinds_$dateString.csv"

if ($AllInsecureLDAPBinds.Count -gt 0) {
    $AllInsecureLDAPBinds | Export-Csv @csvTypeInfo -Path $outputFile
    Write-Host "$($AllInsecureLDAPBinds.Count) record(s) saved to $outputFile"
}
else {
    Write-Host "No insecure LDAP binds found in the last $Hours hours."
}
