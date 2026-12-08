# Expected sync: for every user, group, contact and computer in AD, work out which engine should put it in Entra,
# what Connect Sync currently plans for it (from its connector spaces), and, when Graph is signed in, whether it is
# actually in Entra. Read-only: Get-ADSyncCSObject, Get-ADObject and Graph GETs.

. "$PSScriptRoot\Common.ps1"
$ErrorActionPreference = 'Stop'
$cfg = Get-Ad360Config
$findings = New-Object System.Collections.ArrayList
$started = Get-Date
Import-Module ActiveDirectory -Verbose:$false

$cs = Read-Ad360Data 'connect-sync'
$ov = Read-Ad360Data 'overlap'

# ---------- AD objects ----------
$adObjs = @(Get-ADObject -Server $cfg.domain -LDAPFilter '(|(&(objectCategory=person)(objectClass=user))(objectClass=group)(objectClass=contact)(objectClass=computer))' `
    -Properties objectClass, objectGUID, objectSid, sAMAccountName, userPrincipalName, displayName, isCriticalSystemObject, userAccountControl, 'mS-DS-ConsistencyGuid', groupType, operatingSystem, userCertificate)

# ---------- Connect Sync connector spaces ----------
$connectAvailable = $false
$adCsByDn = @{}       # AD DN (lower) -> CS object
$aadCsByMv = @{}      # MV id -> AAD CS object info
$connectNote = $null
if ($cs -and $cs.installed) {
    try {
        Import-Module ADSync -Verbose:$false
        $adConn = @($cs.connectors | Where-Object { $_.type -eq 'AD' })
        $aadConn = @($cs.connectors | Where-Object { $_.type -ne 'AD' })
        function Get-AllCs([string]$name) {
            $all = @(); $i = 0
            do {
                $page = @(Get-ADSyncCSObject -ConnectorName $name -StartIndex $i -MaxResultCount 500)
                $all += $page; $i += 500
            } while ($page.Count -eq 500)
            $all
        }
        foreach ($c in $adConn) { foreach ($o in Get-AllCs $c.name) { $adCsByDn[$o.DistinguishedName.ToLowerInvariant()] = $o } }
        foreach ($c in $aadConn) {
            foreach ($o in Get-AllCs $c.name) {
                if (-not $o.ConnectedMVObjectId -or "$($o.ConnectedMVObjectId)" -eq '00000000-0000-0000-0000-000000000000') { continue }
                $op = 'none'
                try { $x = [xml]$o.SerializedXml; $d = $x.SelectSingleNode('//unapplied-export/delta'); if ($d) { $op = $d.GetAttribute('operation') } } catch { }
                $aadCsByMv["$($o.ConnectedMVObjectId)"] = [pscustomobject]@{ isConnector = $o.IsConnector; pendingOp = $op; exportError = $o.HasExportError; syncError = $o.HasSyncError; type = $o.ObjectType }
            }
        }
        $connectAvailable = $true
    } catch { $connectNote = "Connector spaces not readable: $($_.Exception.Message)" }
}
$connectScope = @($ov.connectScope)
function Test-ConnectContainer([string]$dn) {
    foreach ($s in $connectScope) {
        if (@($s.include | Where-Object { Test-Ad360DnUnder $dn $_ }).Count -and -not @($s.exclude | Where-Object { Test-Ad360DnUnder $dn $_ }).Count) { return $true }
    }
    $false
}

# ---------- Cloud Sync scope ----------
$cloudContainers = @($ov.containers | ForEach-Object { $_.container })
$cloudSource = $ov.cloudScopeSource
function Test-CloudContainer([string]$dn) { [bool]@($cloudContainers | Where-Object { Test-Ad360DnUnder $dn $_ }).Count }

# ---------- Entra (Graph) ----------
$entraBySid = @{}
$entraAvailable = $false
$entraNote = $null
try {
    $u = Invoke-Ad360GraphList -Eventual -Uri 'https://graph.microsoft.com/v1.0/users?$filter=onPremisesSyncEnabled eq true&$count=true&$top=999&$select=id,displayName,userPrincipalName,onPremisesSecurityIdentifier,onPremisesLastSyncDateTime,onPremisesProvisioningErrors'
    if ($null -ne $u) {
        $g = Invoke-Ad360GraphList -Eventual -Uri 'https://graph.microsoft.com/v1.0/groups?$filter=onPremisesSyncEnabled eq true&$count=true&$top=999&$select=id,displayName,onPremisesSecurityIdentifier,onPremisesLastSyncDateTime,onPremisesProvisioningErrors'
        foreach ($e in @($u) + @($g)) { if ($e.onPremisesSecurityIdentifier) { $entraBySid[$e.onPremisesSecurityIdentifier] = $e } }
        $entraAvailable = $true
    } else { $entraNote = 'Not signed in to Microsoft Graph, so what is actually in Entra is not shown.' }
} catch { $entraNote = "Entra objects not readable: $($_.Exception.Message)" }

# ---------- Per-object verdicts ----------
$rows = foreach ($o in $adObjs) {
    $class = @($o.objectClass)[-1]
    if ($class -eq 'inetOrgPerson') { $class = 'user' }
    if ($class -match 'ManagedServiceAccount') { $class = 'gmsa' }
    $dn = $o.DistinguishedName
    $critical = [bool]$o.isCriticalSystemObject
    $disabled = $class -in 'user', 'computer' -and ($o.userAccountControl -band 2)
    $sid = if ($o.objectSid) { $o.objectSid.Value } else { $null }

    # Connect Sync
    $inConnectOu = Test-ConnectContainer $dn
    $connect = 'out-of-scope'; $connectWhy = 'OU is not in the Connect Sync scope'
    if ($inConnectOu) {
        if (-not $connectAvailable) { $connect = 'unknown'; $connectWhy = 'Connector space not readable' }
        else {
            $cso = $adCsByDn[$dn.ToLowerInvariant()]
            if (-not $cso) { $connect = 'not-imported'; $connectWhy = 'In an included OU but not in the AD connector space yet (object type not selected, or no import since it was created)' }
            elseif (-not $cso.IsConnector -or -not $cso.ConnectedMVObjectId -or "$($cso.ConnectedMVObjectId)" -eq '00000000-0000-0000-0000-000000000000') {
                $connect = 'filtered'
                $connectWhy = if ($critical) { 'Critical system object; the default sync rules filter these out' }
                              elseif ($class -eq 'gmsa') { 'Managed service account; the default sync rules filter these out' }
                              else { 'Imported but filtered out by the inbound sync rules' }
            }
            else {
                $aad = $aadCsByMv["$($cso.ConnectedMVObjectId)"]
                if (-not $aad -or -not $aad.isConnector) {
                    $connect = 'filtered'
                    $connectWhy = if ($critical) { 'Critical system object; the default outbound rules never send these to Entra' }
                                  elseif ($class -eq 'computer') { 'Computers sync only as devices (Windows 10+ with a userCertificate)' }
                                  else { 'In the metaverse but no outbound rule sends it to Entra' }
                }
                elseif ($aad.pendingOp -eq 'add') { $connect = 'pending-add'; $connectWhy = 'Will be created in Entra on the next export' }
                elseif ($aad.pendingOp -eq 'delete') { $connect = 'pending-delete'; $connectWhy = 'Will be deleted from Entra on the next export' }
                elseif ($aad.pendingOp -in 'update', 'replace') { $connect = 'pending-update'; $connectWhy = 'In Entra, with changes waiting to export' }
                else { $connect = 'synced'; $connectWhy = 'Joined in Entra, nothing pending' }
                if ($aad -and ($aad.exportError -or $aad.syncError)) { $connectWhy += ' (has a sync or export error)' }
            }
        }
    }

    # Cloud Sync (users and groups in the scoped OUs; system objects and computers are never provisioned)
    $cloud = 'out-of-scope'; $cloudWhy = 'OU is not in the Cloud Sync scope'
    if (Test-CloudContainer $dn) {
        if ($class -in 'computer', 'gmsa') { $cloudWhy = 'Cloud Sync does not sync computers or devices' }
        elseif ($critical) { $cloud = 'excluded'; $cloudWhy = 'Critical system object' }
        else { $cloud = 'expected'; $cloudWhy = if ($cloudSource -eq 'graph') { 'In the job scope' } else { 'Assumed scope (config.json)' } }
    }

    # Entra
    $entra = $null
    if ($entraAvailable -and $sid) {
        $e = $entraBySid[$sid]
        $entra = if ($e) { [pscustomobject]@{ present = $true; lastSyncUtc = $e.onPremisesLastSyncDateTime; errors = @($e.onPremisesProvisioningErrors).Count } } else { [pscustomobject]@{ present = $false } }
    }

    $engines = @()
    if ($connect -in 'synced', 'pending-add', 'pending-update') { $engines += 'Connect' }
    if ($cloud -eq 'expected') { $engines += 'Cloud' }

    [pscustomobject]@{
        name = if ($o.displayName) { $o.displayName } else { $o.Name }
        sam = $o.sAMAccountName; upn = $o.userPrincipalName; class = $class; dn = $dn
        disabled = [bool]$disabled; critical = $critical
        consistencyGuid = [bool]$o.'mS-DS-ConsistencyGuid'
        connect = $connect; connectWhy = $connectWhy
        cloud = $cloud; cloudWhy = $cloudWhy
        engines = $engines
        entra = $entra
    }
}
$rows = @($rows | Sort-Object class, name)

# ---------- Findings ----------
$both = @($rows | Where-Object { $_.engines.Count -gt 1 })
$expected = @($rows | Where-Object { $_.engines.Count -gt 0 })
if ($entraAvailable) {
    $missing = @($expected | Where-Object { $_.entra -and -not $_.entra.present -and $_.connect -ne 'pending-add' })
    $extra = @($rows | Where-Object { $_.entra -and $_.entra.present -and -not $_.engines.Count })
    if ($missing.Count) { [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Expected sync' -Title "$($missing.Count) object(s) expected in Entra are not there" -Detail (($missing | Select-Object -First 5 | ForEach-Object { $_.name }) -join ', '))) }
    if ($extra.Count) { [void]$findings.Add((New-Ad360Finding -Severity info -Area 'Expected sync' -Title "$($extra.Count) object(s) are in Entra but no engine should be syncing them" -Detail "They were synced earlier and are now out of scope, or are kept by an engine ad360 cannot see. $(( $extra | Select-Object -First 5 | ForEach-Object { $_.name }) -join ', ')")) }
}
$svc = @($expected | Where-Object { $_.class -eq 'user' -and $_.sam -match '^(svc|sa)[-_]' })
if ($svc.Count) { [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Expected sync' -Title "$($svc.Count) service account(s) are expected to sync to Entra" -Detail "$(($svc | ForEach-Object { $_.sam }) -join ', '). Service accounts usually shouldn't exist in Entra; scope them out.")) }

$sum = @{}
foreach ($k in 'user', 'group', 'contact', 'computer', 'gmsa') {
    $r = @($rows | Where-Object class -eq $k)
    $sum[$k] = [pscustomobject]@{
        total = $r.Count
        connect = @($r | Where-Object { $_.engines -contains 'Connect' }).Count
        cloud = @($r | Where-Object { $_.engines -contains 'Cloud' }).Count
        both = @($r | Where-Object { $_.engines.Count -gt 1 }).Count
        none = @($r | Where-Object { -not $_.engines.Count }).Count
        inEntra = if ($entraAvailable) { @($r | Where-Object { $_.entra.present }).Count } else { $null }
    }
}

$result = [pscustomobject]@{
    collectedAt = ConvertTo-Ad360Utc (Get-Date)
    durationMs = [int]((Get-Date) - $started).TotalMilliseconds
    connectAvailable = $connectAvailable; connectNote = $connectNote; connectStaging = [bool]$cs.settings.stagingMode
    cloudScopeSource = $cloudSource; cloudContainers = $cloudContainers
    entraAvailable = $entraAvailable; entraNote = $entraNote
    summary = [pscustomobject]$sum
    bothCount = $both.Count
    objects = $rows
    findings = @($findings)
}
Write-Ad360Data -Name 'sync-expected' -Object $result
$result
