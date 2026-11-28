<#
.SYNOPSIS
    Harvests Active Directory domain topology, FSMO roles, sites, subnets, replication site links,
    OUs, and privileged group memberships to generate an AI Agent Knowledge Base JSON.

.DESCRIPTION
    Phase 1 (Discovery & Learning) of the AI-Powered Active Directory Monitoring Agent (`ad-ai-agent`).
    Performs safe, read-only queries against Active Directory using LDAP/ADWS via the ActiveDirectory and
    GroupPolicy PowerShell modules. Outputs a structured snapshot (`ad_knowledge_base.json`) used by the
    AI Agent engine for topology-aware reasoning and offline diagnosis.

.PARAMETER DomainName
    Target AD domain name. If omitted, defaults to the current logon domain.

.PARAMETER Server
    Specific Domain Controller to query. Defaults to automatic discovery.

.PARAMETER OutputPath
    File path where the JSON snapshot is written.
    Defaults to .\ad_knowledge_base.json.

.EXAMPLE
    .\Get-ADAgentDiscovery.ps1 -OutputPath "C:\Temp\ad_knowledge_base.json"

.NOTES
    Read-Only: Yes. Does not modify Active Directory objects or schema.
    Modules required: ActiveDirectory, GroupPolicy

    PowerShell 7 note (2026-11-28, documentation only, no code change):
    GroupPolicy has no native PowerShell 7 build and loads through the
    Windows PowerShell compatibility layer, which returns deserialized
    objects. Until the GPO fields of ad_knowledge_base.json have been
    compared between a 5.1 run and a PowerShell 7 run, run discovery with
    Windows PowerShell 5.1. cli.py already prefers powershell.exe and only
    falls back to pwsh when 5.1 is not installed.
#>

#requires -Version 5.1
#requires -Modules ActiveDirectory

[CmdletBinding()]
param(
    [string]$DomainName,

    [string]$Server,

    [string]$OutputPath = '.\ad_knowledge_base.json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Write-Host "[+] Initializing AD Agent Discovery Engine..." -ForegroundColor Cyan

# Parse Target Domain & Server arguments
$adParams = @{}
if ($DomainName) { $adParams['Server'] = $DomainName }
if ($Server)     { $adParams['Server'] = $Server }

try {
    $forest = Get-ADForest @adParams
    $domain = Get-ADDomain @adParams
}
catch {
    Write-Error "Failed to query Active Directory domain/forest: $_"
    exit 1
}

Write-Host "    [Forest] $($forest.Name) (Mode: $($forest.ForestMode))" -ForegroundColor Green
Write-Host "    [Domain] $($domain.DNSRoot) (Mode: $($domain.DomainMode))" -ForegroundColor Green

# 1. Capture FSMO Roles
Write-Host "[+] Collecting FSMO Role locations..." -ForegroundColor Cyan
$fsmoRoles = [ordered]@{
    schema_master        = $forest.SchemaMaster
    domain_naming_master = $forest.DomainNamingMaster
    pdc_emulator         = $domain.PDCEmulator
    rid_master           = $domain.RIDMaster
    infrastructure_master= $domain.InfrastructureMaster
}

# Helper to check FSMOs held by a DC
function Get-FSMOListForDC {
    param([string]$DcHost)
    $held = @()
    if ($fsmoRoles.schema_master -like "*$DcHost*")         { $held += "SchemaMaster" }
    if ($fsmoRoles.domain_naming_master -like "*$DcHost*")  { $held += "DomainNamingMaster" }
    if ($fsmoRoles.pdc_emulator -like "*$DcHost*")          { $held += "PDCEmulator" }
    if ($fsmoRoles.rid_master -like "*$DcHost*")            { $held += "RIDMaster" }
    if ($fsmoRoles.infrastructure_master -like "*$DcHost*") { $held += "InfrastructureMaster" }
    return $held
}

# 2. Collect Domain Controllers
Write-Host "[+] Collecting Domain Controllers..." -ForegroundColor Cyan
$dcObjects = Get-ADDomainController -Filter * @adParams
$dcList = foreach ($dc in $dcObjects) {
    [ordered]@{
        name              = $dc.Name
        hostname          = $dc.HostName
        domain            = $dc.Domain
        site              = $dc.Site
        ipv4_address      = $dc.IPv4Address
        is_global_catalog = $dc.IsGlobalCatalog
        operating_system  = $dc.OperatingSystem
        fsmo_roles_held   = (Get-FSMOListForDC -DcHost $dc.HostName)
    }
}

# 3. Collect Sites & Subnets
Write-Host "[+] Collecting AD Sites & Subnets..." -ForegroundColor Cyan
$siteObjects = Get-ADReplicationSite -Filter * @adParams
$subnetObjects = Get-ADReplicationSubnet -Filter * @adParams

$siteList = foreach ($site in $siteObjects) {
    $matchedSubnets = $subnetObjects | Where-Object { $_.Site -like "*$($site.Name)*" } | Select-Object -ExpandProperty Name
    [ordered]@{
        name    = $site.Name
        subnets = @($matchedSubnets)
    }
}

$subnetList = foreach ($sub in $subnetObjects) {
    $siteName = if ($sub.Site) { ($sub.Site -split ',')[0] -replace '^CN=' } else { 'Unassigned' }
    [ordered]@{
        name = $sub.Name
        site = $siteName
    }
}

# 4. Collect Replication Site Links
Write-Host "[+] Collecting Replication Site Links..." -ForegroundColor Cyan
$linkObjects = Get-ADReplicationSiteLink -Filter * @adParams
$linkList = foreach ($link in $linkObjects) {
    $includedSites = foreach ($s in $link.SitesIncluded) {
        ($s -split ',')[0] -replace '^CN='
    }
    [ordered]@{
        name                         = $link.Name
        cost                         = $link.Cost
        replication_interval_minutes = $link.ReplicationFrequencyInMinutes
        sites_included               = @($includedSites)
    }
}

# 5. Collect Privileged Group Memberships
Write-Host "[+] Collecting Privileged Group Memberships..." -ForegroundColor Cyan
$privGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins')
$privGroupList = @()

foreach ($groupName in $privGroups) {
    try {
        $grp = Get-ADGroup -Identity $groupName -ErrorAction SilentlyContinue @adParams
        if ($grp) {
            $members = Get-ADGroupMember -Identity $grp -Recursive -ErrorAction SilentlyContinue @adParams | Select-Object -ExpandProperty SamAccountName
            $privGroupList += [ordered]@{
                group_name          = $groupName
                distinguished_name  = $grp.DistinguishedName
                members             = @($members)
            }
        }
    }
    catch {
        Write-Warning "Could not query group '$groupName': $_"
    }
}

# Assemble final Knowledge Graph Object
$knowledgeBase = [ordered]@{
    collected_at       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    forest_name        = $forest.Name
    domains            = @(
        [ordered]@{
            domain_name   = $domain.DNSRoot
            domain_mode   = $domain.DomainMode
            parent_domain = $domain.ParentDomain
        }
    )
    fsmo_roles         = $fsmoRoles
    domain_controllers = @($dcList)
    sites              = @($siteList)
    subnets            = @($subnetList)
    replication_links  = @($linkList)
    privileged_groups  = @($privGroupList)
}

# Export to UTF-8 without BOM JSON
Write-Host "[+] Writing Knowledge Base snapshot to '$OutputPath'..." -ForegroundColor Cyan
$jsonContent = $knowledgeBase | ConvertTo-Json -Depth 6
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Resolve-Path -Path (Split-Path $OutputPath -Parent) -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Path) + "\$(Split-Path $OutputPath -Leaf)", $jsonContent, $utf8NoBom)

Write-Host "[+] AD Agent Discovery completed successfully!" -ForegroundColor Green
