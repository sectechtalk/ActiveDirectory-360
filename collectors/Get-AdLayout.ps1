# AD layout: forest, domains, sites, DCs, FSMO roles, OU tree and object counts. Read-only.
param([string]$Server)

. "$PSScriptRoot\Common.ps1"
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -Verbose:$false

$cfg = Get-Ad360Config
if (-not $Server) { $Server = $cfg.domain }
$findings = New-Object System.Collections.ArrayList
$started = Get-Date

$forest = Get-ADForest -Server $Server
$rootDse = Get-ADRootDSE -Server $Server
$schemaVer = (Get-ADObject -Server $Server -Identity $rootDse.schemaNamingContext -Properties objectVersion).objectVersion
$recycle = Get-ADOptionalFeature -Server $Server -Filter "Name -eq 'Recycle Bin Feature'"
$dsConfig = Get-ADObject -Server $Server -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$($rootDse.configurationNamingContext)" -Properties tombstoneLifetime
$tsl = if ($dsConfig.tombstoneLifetime) { [int]$dsConfig.tombstoneLifetime } else { 60 }

# Sites, subnets, links
$subnets = @(Get-ADReplicationSubnet -Server $Server -Filter * -Properties Site)
$sites = @(Get-ADReplicationSite -Server $Server -Filter * | ForEach-Object {
    $siteDn = $_.DistinguishedName
    [pscustomobject]@{
        name    = $_.Name
        subnets = @($subnets | Where-Object { $_.Site -eq $siteDn } | ForEach-Object { $_.Name })
    }
})
$siteLinks = @(Get-ADReplicationSiteLink -Server $Server -Filter * | ForEach-Object {
    [pscustomobject]@{
        name = $_.Name; cost = $_.Cost; intervalMinutes = $_.ReplicationFrequencyInMinutes
        sites = @($_.SitesIncluded | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' })
    }
})

$domains = @()
$allDcs = @()
foreach ($dn in $forest.Domains) {
    $d = Get-ADDomain -Server $dn
    $dcs = @(Get-ADDomainController -Server $dn -Filter * | ForEach-Object {
        $ldap = Test-Ad360Port -HostName $_.HostName -Port 389
        [pscustomobject]@{
            name        = $_.Name
            hostName    = $_.HostName
            domain      = $dn
            site        = $_.Site
            ipv4        = $_.IPv4Address
            os          = $_.OperatingSystem
            osVersion   = $_.OperatingSystemVersion
            isGC        = $_.IsGlobalCatalog
            isRODC      = $_.IsReadOnly
            fsmo        = @($_.OperationMasterRoles | ForEach-Object { "$_" })
            ldapReachable = $ldap
        }
    })
    foreach ($dc in $dcs) {
        if (-not $dc.ldapReachable) {
            [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'AD' -Title "DC $($dc.name) is not answering on LDAP (389)" -Detail "Checked from $env:COMPUTERNAME."))
        }
    }
    $allDcs += $dcs

    # Object counts and the OU tree (one pass per class, aggregated by parent DN)
    $users = @(Get-ADUser -Server $dn -Filter * -Properties Enabled, LastLogonTimestamp, AdminCount)
    $computers = @(Get-ADComputer -Server $dn -Filter * -Properties Enabled)
    $groups = @(Get-ADGroup -Server $dn -Filter *)
    $contacts = @(Get-ADObject -Server $dn -LDAPFilter '(objectClass=contact)')
    $gmsas = @(Get-ADServiceAccount -Server $dn -Filter *)
    $ous = @(Get-ADOrganizationalUnit -Server $dn -Filter * -Properties ProtectedFromAccidentalDeletion, Description, gPLink)
    $topContainers = @(Get-ADObject -Server $dn -SearchBase $d.DistinguishedName -SearchScope OneLevel -LDAPFilter '(|(objectClass=container)(objectClass=builtinDomain))')

    function Get-ParentDn([string]$x) { $i = $x.IndexOf(','); while ($i -gt 0 -and $x[$i - 1] -eq '\') { $i = $x.IndexOf(',', $i + 1) }; $x.Substring($i + 1) }
    $count = @{}
    function Add-Count($parent, $kind) {
        $k = $parent.ToLowerInvariant()
        if (-not $count.ContainsKey($k)) { $count[$k] = @{ users = 0; computers = 0; groups = 0; contacts = 0; gmsas = 0 } }
        $count[$k][$kind]++
    }
    foreach ($o in $users) { Add-Count (Get-ParentDn $o.DistinguishedName) 'users' }
    foreach ($o in $computers) { Add-Count (Get-ParentDn $o.DistinguishedName) 'computers' }
    foreach ($o in $groups) { Add-Count (Get-ParentDn $o.DistinguishedName) 'groups' }
    foreach ($o in $contacts) { Add-Count (Get-ParentDn $o.DistinguishedName) 'contacts' }
    foreach ($o in $gmsas) { Add-Count (Get-ParentDn $o.DistinguishedName) 'gmsas' }

    $nodes = @()
    foreach ($ou in $ous) {
        $c = $count[$ou.DistinguishedName.ToLowerInvariant()]
        $nodes += [pscustomobject]@{
            dn = $ou.DistinguishedName; name = $ou.Name; type = 'ou'; parent = (Get-ParentDn $ou.DistinguishedName)
            protected = [bool]$ou.ProtectedFromAccidentalDeletion; gpoLinked = [bool]$ou.gPLink; description = $ou.Description
            counts = if ($c) { $c } else { @{ users = 0; computers = 0; groups = 0; contacts = 0; gmsas = 0 } }
        }
        if (-not $ou.ProtectedFromAccidentalDeletion) {
            [void]$findings.Add((New-Ad360Finding -Severity info -Area 'AD' -Title "OU '$($ou.Name)' is not protected from accidental deletion" -Detail $ou.DistinguishedName))
        }
    }
    foreach ($ct in $topContainers) {
        $c = $count[$ct.DistinguishedName.ToLowerInvariant()]
        if (-not $c -and $ct.Name -notin 'Users', 'Computers', 'Managed Service Accounts', 'Builtin') { continue }
        $nodes += [pscustomobject]@{
            dn = $ct.DistinguishedName; name = $ct.Name; type = 'container'; parent = $d.DistinguishedName
            protected = $null; gpoLinked = $false; description = $null
            counts = if ($c) { $c } else { @{ users = 0; computers = 0; groups = 0; contacts = 0; gmsas = 0 } }
        }
    }

    # Replication health for this domain's DCs
    $repl = @()
    try {
        $repl = @(Get-ADReplicationPartnerMetadata -Target $dn -Scope Domain -Partition * -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                server = ($_.Server -split '\.')[0]; partner = (($_.Partner -split ',')[1] -replace '^CN='); partition = $_.Partition
                lastSuccess = ConvertTo-Ad360Utc $_.LastReplicationSuccess; lastResult = $_.LastReplicationResult
                consecutiveFailures = $_.ConsecutiveReplicationFailures
            }
        })
    } catch { }
    foreach ($r in $repl | Where-Object { $_.consecutiveFailures -gt 0 }) {
        [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'AD' -Title "Replication failing: $($r.server) from $($r.partner)" -Detail "$($r.partition), $($r.consecutiveFailures) consecutive failures, last result $($r.lastResult)."))
    }

    $enabledUsers = @($users | Where-Object Enabled).Count
    $staleCut = (Get-Date).AddDays(-90).ToFileTimeUtc()
    $domains += [pscustomobject]@{
        name = $d.DNSRoot; netbios = $d.NetBIOSName; dn = $d.DistinguishedName; mode = "$($d.DomainMode)"
        parent = $d.ParentDomain
        fsmo = [pscustomobject]@{ pdc = $d.PDCEmulator; rid = $d.RIDMaster; infrastructure = $d.InfrastructureMaster }
        dcCount = $dcs.Count
        counts = [pscustomobject]@{
            users = $users.Count; usersEnabled = $enabledUsers; usersDisabled = $users.Count - $enabledUsers
            usersStale90d = @($users | Where-Object { $_.Enabled -and (-not $_.LastLogonTimestamp -or $_.LastLogonTimestamp -lt $staleCut) }).Count
            adminCount = @($users | Where-Object { $_.AdminCount -eq 1 }).Count
            computers = $computers.Count; groups = $groups.Count; contacts = $contacts.Count; gmsas = $gmsas.Count; ous = $ous.Count
        }
        tree = $nodes
        replication = $repl
    }
}

if (-not $recycle.EnabledScopes) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'AD' -Title 'AD Recycle Bin is not enabled' -Detail 'Restoring a deleted synced object from the Recycle Bin keeps its objectGUID and consistency GUID, so it rejoins its cloud object instead of creating a duplicate.'))
}
if ($allDcs.Count -lt 2) {
    [void]$findings.Add((New-Ad360Finding -Severity info -Area 'AD' -Title "Only $($allDcs.Count) domain controller in the forest" -Detail 'Fine for a lab; there is no replica to fail over to.'))
}

$result = [pscustomobject]@{
    collectedAt = ConvertTo-Ad360Utc (Get-Date)
    durationMs  = [int]((Get-Date) - $started).TotalMilliseconds
    collectedFrom = $env:COMPUTERNAME
    forest = [pscustomobject]@{
        name = $forest.Name; rootDomain = $forest.RootDomain; mode = "$($forest.ForestMode)"
        schemaVersion = $schemaVer; upnSuffixes = @($forest.UPNSuffixes); domains = @($forest.Domains)
        globalCatalogs = @($forest.GlobalCatalogs)
        fsmo = [pscustomobject]@{ schema = $forest.SchemaMaster; domainNaming = $forest.DomainNamingMaster }
        recycleBinEnabled = [bool]$recycle.EnabledScopes
        tombstoneLifetimeDays = $tsl
    }
    sites = $sites
    siteLinks = $siteLinks
    domainControllers = $allDcs
    domains = $domains
    findings = @($findings)
}
Write-Ad360Data -Name 'ad-layout' -Object $result
$result
