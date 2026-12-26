<#
.SYNOPSIS
    Reports currently locked Active Directory accounts and the
    computers that caused the lockouts.

.DESCRIPTION
    Queries all locked out accounts using Search-ADAccount, then
    parses Security Event ID 4740 on the PDC Emulator to identify
    which computers triggered each lockout.

    Outputs three report formats:
    - Plain text list of locked accounts
    - CSV with lockout source computers per user
    - Colour-coded HTML report sorted by username

    All reports are copied to a shared path and optionally
    emailed to a distribution group.

.PARAMETER TempPath
    Local path for temporary file storage during report generation.
    Defaults to C:\temp.

.PARAMETER SharedPath
    Network share path where final reports are written.
    Defaults to \\server\AccountLockout.

.PARAMETER LookbackMilliseconds
    How far back to search event logs in milliseconds.
    Default is 4233600000 (7 weeks).

.EXAMPLE
    .\Get-AccountLockoutReport.ps1
    Runs with default paths and 7-week lookback.

.EXAMPLE
    .\Get-AccountLockoutReport.ps1 -TempPath "D:\temp" -SharedPath "\\fileserver\Reports\Lockouts" -LookbackMilliseconds 86400000
    Runs with custom paths and a 24-hour lookback window.

.NOTES
    Author:   K Shankar R Karanth
    Website:  https://karanth.ovh
    Version:  1.2
    Requires: ActiveDirectory module, read access to Security
              event log on PDC Emulator, run as Domain Admin
              or equivalent.
              Runs on Windows PowerShell 5.1 or PowerShell 7.x.

    Version 1.1 changes (2026-11-28):
    - Bug fix: -LookbackMilliseconds was typed [int], but its default
      of 4233600000 (7 weeks) is larger than Int32.MaxValue, so the
      script failed at startup with "Cannot convert value 4233600000
      to type System.Int32" whenever it ran without that parameter.
      It is now [long].
    - PowerShell 7 note (see below).

    Version 1.2 changes (2026-11-28, found by a live test run):
    - Bug fix: TempPath and SharedPath were never created. If TempPath did
      not exist, every write and copy failed, yet the script still printed
      "Reports written to <SharedPath>". Both folders are now created up
      front (the run stops with exit code 1 if that fails).
    - Only files that were actually produced are copied; the final message
      lists them, or says nothing was produced. Copy failures are errors.
    - TempPath and SharedPath may now be the same folder (previously the
      "remove old shared copies" step deleted the reports just written).

    PowerShell 7 note: Send-MailMessage still works in PowerShell 7
      but is marked obsolete by Microsoft. The text report written with
      Out-File is UTF-16 on 5.1 and UTF-8 (no BOM) on PowerShell 7.
#>

param (
    [string]$TempPath            = "C:\temp",
    [string]$SharedPath          = "\\server\AccountLockout",
    # [long], not [int]: the 7-week default (4233600000) exceeds Int32.MaxValue.
    [ValidateRange(1, [long]::MaxValue)]
    [long]$LookbackMilliseconds  = 4233600000
)

# Windows PowerShell 5.1 needs -NoTypeInformation to keep '#TYPE' lines out of CSV
# files. PowerShell 7 never writes them, and 7.7+ warns that the switch is
# obsolete, so it is only passed on 5.1 (splatted into each Export-Csv call).
$csvTypeInfo = if ($PSVersionTable.PSVersion.Major -lt 6) { @{ NoTypeInformation = $true } } else { @{} }

# ============ FUNCTIONS ============

function Remove-ExistingFile {
    param([string[]]$Files)
    foreach ($f in $Files) {
        if (Test-Path $f) {
            Remove-Item $f -ErrorAction SilentlyContinue
        }
    }
}

function Write-ProgressInfo {
    param(
        [string]$Message,
        [string]$Color = 'Yellow'
    )
    Write-Host $Message -ForegroundColor $Color
}

function Send-ReportEmail {
    param(
        [string]$From,
        [string]$To,
        [string]$Subject,
        [string]$Body,
        [string[]]$Attachments,
        [string]$SmtpServer
    )
    try {
        Send-MailMessage -From $From -To $To -Subject $Subject `
            -Body $Body -Attachments $Attachments -SmtpServer $SmtpServer
        Write-ProgressInfo "Email sent to $To" -Color Green
    }
    catch {
        Write-ProgressInfo "Failed to send email: $_" -Color Red
    }
}

# ============ EMAIL CONFIGURATION ============
# Uncomment along with the EMAIL SUMMARY block near the bottom to enable
# email reporting. Update these values before enabling.

# $emailFrom = 'ad.monitoring@example.com'
# $emailTo   = 'domainadmins@example.com'
# $emailSmtp = 'smtp.example.com'

# ============ FILE PATHS ============

$fileLockList    = "$TempPath\List_of_locked_users.txt"
$fileLockCsvTemp = "$TempPath\Computers_Causing_locked_users.csv"
$fileLockCsvSort = "$TempPath\sorted.csv"
$fileLockHtml    = "$TempPath\Computers_Causing_Lockouts.html"
$shareLocklist   = "$SharedPath\List_of_locked_users.txt"
$shareLockCsv    = "$SharedPath\Computers_Causing_locked_users.csv"
$shareLockHtml   = "$SharedPath\Computers_Causing_Lockouts.html"

# Create both folders up front. Before 1.2 a missing TempPath made every
# write fail while the script still reported success.
foreach ($folder in @($TempPath, $SharedPath)) {
    if (-not (Test-Path -LiteralPath $folder)) {
        try {
            New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop | Out-Null
        }
        catch {
            Write-Error "Cannot create output folder '$folder': $($_.Exception.Message)"
            exit 1
        }
    }
}
$sameFolder = (Resolve-Path -LiteralPath $TempPath).ProviderPath.TrimEnd('\') -eq (Resolve-Path -LiteralPath $SharedPath).ProviderPath.TrimEnd('\')

Remove-ExistingFile -Files @($fileLockList, $fileLockCsvTemp, $fileLockCsvSort)

# ============ DISCOVER PDC AND LOCKED USERS ============

$startDate   = Get-Date
$pdc         = Get-ADDomainController -Discover -Service PrimaryDC
$lockedUsers = Search-ADAccount -LockedOut | Select-Object -ExpandProperty Name
$userCount   = $lockedUsers.Count

$lockedUsers | Out-File $fileLockList

Write-ProgressInfo "Locked out accounts found: $userCount" -Color Red
Write-ProgressInfo "Querying PDC $($pdc.Name) for lockout source computers..." -Color Yellow

# ============ QUERY EVENT ID 4740 PER USER ============

$pass = 1
foreach ($user in $lockedUsers) {
    Write-ProgressInfo "Processing: $user ($pass of $userCount)" -Color Blue

    try {
        $xPath = "*[System[EventID=4740 and TimeCreated[timediff(@SystemTime) <= $LookbackMilliseconds]]" +
                 " and EventData[Data[@Name='TargetUserName']='$user']]"

        Get-WinEvent -ComputerName $pdc.Name -LogName Security `
            -FilterXPath $xPath -ErrorAction Stop |
            Select-Object TimeCreated,
                @{ Name = 'User Name';    Expression = { $_.Properties[0].Value } },
                @{ Name = 'Source Host';  Expression = { $_.Properties[1].Value } } |
            Export-Csv -Path $fileLockCsvTemp -Append @csvTypeInfo -Force
    }
    catch {
        Write-ProgressInfo "Error processing $user : $_" -Color Red
    }

    $pass++
}

$endDate  = Get-Date
$duration = [math]::Round((New-TimeSpan -Start $startDate -End $endDate).TotalMinutes, 2)

# ============ BUILD HTML REPORT ============

$htmlHead = @'
<title>Computers Causing Lockouts</title>
<style>
body  { background:#f3f4f6; color:#22223b; font-family:"Segoe UI",Arial,sans-serif; font-size:16px; margin:20px; }
h1    { color:#2a394f; border-bottom:2px solid #c9d6e3; padding-bottom:8px; }
table { border-collapse:collapse; width:100%; background:#fff; margin-top:20px; }
th,td { border:1px solid #e1e5ee; padding:10px; text-align:left; }
th    { background:#eaf0fa; }
tr:nth-child(even) td { background:#f8f8fc; }
</style>
'@

$htmlBody = '<h1>Computers Causing Lockouts — Sorted by User Name</h1>'

# ============ SORT CSV AND WRITE REPORTS ============

try {
    if (Test-Path $fileLockCsvTemp) {
        Import-Csv -Path $fileLockCsvTemp |
            Sort-Object 'User Name' |
            Export-Csv -Path $fileLockCsvSort @csvTypeInfo

        Import-Csv -Path $fileLockCsvSort |
            ConvertTo-Html -Head $htmlHead -Body $htmlBody |
            Out-File $fileLockHtml -Force
    }
    else {
        Write-ProgressInfo "No event data found — CSV not generated." -Color Yellow
    }
}
catch {
    Write-ProgressInfo "Error generating HTML report: $_" -Color Red
}

# ============ COPY TO SHARED PATH ============

# Copy only files that were actually produced, and report what happened.
# When TempPath and SharedPath are the same folder there is nothing to copy
# (and removing the "shared" copies would delete the reports just written).
$copyPairs = @(
    @{ Source = $fileLockList;    Destination = $shareLocklist },
    @{ Source = $fileLockCsvTemp; Destination = $shareLockCsv  },
    @{ Source = $fileLockHtml;    Destination = $shareLockHtml }
)
$delivered = [System.Collections.Generic.List[string]]::new()
$copyFailures = 0

if (-not $sameFolder) {
    Remove-ExistingFile -Files @($shareLocklist, $shareLockCsv, $shareLockHtml)
}

foreach ($pair in $copyPairs) {
    if (-not (Test-Path -LiteralPath $pair.Source)) { continue }
    if ($sameFolder) {
        $delivered.Add($pair.Source)
        continue
    }
    try {
        Copy-Item -LiteralPath $pair.Source -Destination $pair.Destination -Force -ErrorAction Stop
        $delivered.Add($pair.Destination)
    }
    catch {
        $copyFailures++
        Write-ProgressInfo "Failed to copy $($pair.Source) to $($pair.Destination): $_" -Color Red
    }
}

if ($delivered.Count -gt 0) {
    Write-ProgressInfo "Reports written to ${SharedPath}: $((($delivered | ForEach-Object { Split-Path $_ -Leaf }) -join ', '))" -Color Green
}
else {
    Write-ProgressInfo "No report files were produced, so nothing was written to $SharedPath." -Color Yellow
}
if ($copyFailures -gt 0) {
    Write-Error "$copyFailures report file(s) could not be copied to $SharedPath."
}

<# ============ EMAIL SUMMARY (uncomment to enable) ============

 $emailSubject = "User Lockout Report — $userCount account(s) locked"
 $emailBody = @"
 There are $userCount account(s) locked out at this time.
 Generated by scheduled task on $env:COMPUTERNAME
 Started: $startDate — Duration: $duration minutes

 Attachments:
 1. List of locked accounts
 2. CSV report of lockout source computers
 3. HTML report of lockout source computers

 Reports also available at:
 $shareLockCsv
 $shareLockHtml
 $shareLocklist

 NOTE: Only accounts with Event ID 4740 recorded on the PDC
 Emulator within the lookback window are included. Reports
 may not be fully inclusive if events have been overwritten.
 "@

 Send-ReportEmail -From $emailFrom -To $emailTo -Subject $emailSubject `
     -Body $emailBody -Attachments @($fileLockList, $fileLockCsvTemp, $fileLockHtml) `
     -SmtpServer $emailSmtp
#>
Write-ProgressInfo "Complete. Duration: $duration minutes." -Color Green