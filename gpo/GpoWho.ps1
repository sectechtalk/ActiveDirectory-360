# Who changed it, and when.
#   When + where: msDS-ReplAttributeMetaData (LDAP, no auditing needed) gives each attribute's last originating
#                 change time and the DC it was made on.
#   Who:          event 5136 (and 5137 create / 5141 delete) in that DC's Security log, read over the Remote Event
#                 Log RPC interface (Get-WinEvent -ComputerName). This is not WinRM. It needs the narrow audit
#                 entries from gpo\Set-GpoAuditSacl.ps1 and "Audit Directory Service Changes: Success" on the DCs.
# If the Security log can't be read, the change still gets its time and DC, with the person marked unknown.

Set-StrictMode -Off

# Attributes whose changes matter, per kind of object.
$script:GpoTrackedAttrs = @{
    gpo = 'versionNumber', 'gPCMachineExtensionNames', 'gPCUserExtensionNames', 'gPCWQLFilter', 'displayName', 'flags', 'gPCFileSysPath', 'nTSecurityDescriptor'
    som = 'gPLink', 'gPOptions'
    wmi = 'msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2', 'msWMI-ChangeDate'
}

function ConvertFrom-GpoEventXml {
    param($Event)
    [xml]$x = $Event.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $op = switch ($d['OperationType']) { '%%14674' { 'value added' } '%%14675' { 'value deleted' } default { $d['OperationType'] } }
    [ordered]@{
        id        = $Event.Id
        at        = $Event.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        dc        = $Event.MachineName
        user      = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
        userSid   = $d['SubjectUserSid']
        objectDn  = $d['ObjectDN']
        attribute = $d['AttributeLDAPDisplayName']
        value     = $d['AttributeValue']
        operation = $op
        correlation = $d['OpCorrelationID']
    }
}

# 5136/5137/5141 on one DC for one object DN in a time window. Returns @() when nothing matches.
function Get-GpoDsChangeEvents {
    param($Ctx, [string]$ComputerName, [string]$ObjectDn, [datetime]$FromUtc, [datetime]$ToUtc, [int[]]$Ids = @(5136, 5137, 5141))
    $dnEsc = $ObjectDn.Replace("'", '&apos;')
    $idf = ($Ids | ForEach-Object { "EventID=$_" }) -join ' or '
    $xp = "*[System[($idf) and TimeCreated[@SystemTime>='$($FromUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z'))' and @SystemTime<='$($ToUtc.ToString('yyyy-MM-ddTHH:mm:ss.999Z'))']]] and *[EventData[Data[@Name='ObjectDN']='$dnEsc']]"
    $p = @{ ComputerName = $ComputerName; LogName = 'Security'; FilterXPath = $xp; MaxEvents = 200; ErrorAction = 'Stop' }
    if ($Ctx.credential) { $p.Credential = $Ctx.credential }
    try { @(Get-WinEvent @p | ForEach-Object { ConvertFrom-GpoEventXml $_ }) }
    catch {
        if ($_.Exception.Message -match 'No events were found') { return }
        throw
    }
}

# For each change from Compare-GpoState, work out when/where (metadata) and who (5136). $SinceUtc is the previous
# snapshot time; only metadata newer than that is used. Adds .by, .at, .dc, .source to each change.
function Add-GpoAttribution {
    param($Ctx, $Changes, $State, [datetime]$SinceUtc, [int]$WindowMinutes = 3)
    $status = [ordered]@{ eventsRead = 0; errors = @() }
    $dcs = $null
    foreach ($c in $Changes) {
        $dn = switch ($c.kind) { { $_ -like 'gpo-*' } { $c.dn } 'links-changed' { $c.som } { $_ -like 'wmi-*' } { if ($State.wmiFilters[$c.id]) { $State.wmiFilters[$c.id].dn } } }
        $class = switch -Wildcard ($c.kind) { 'gpo-*' { 'gpo' } 'links-*' { 'som' } 'wmi-*' { 'wmi' } }
        $c.by = $null; $c.at = $null; $c.dc = $null; $c.source = $null
        if (-not $dn) { continue }
        $meta = @()
        if ($c.kind -ne 'gpo-deleted' -and $c.kind -ne 'wmi-filter-deleted') {
            try { $meta = @(Get-GpoReplMetadata $Ctx $dn $script:GpoTrackedAttrs[$class] | Where-Object { $_.changed -and ([datetime]$_.changed).ToUniversalTime() -gt $SinceUtc.AddMinutes(-1) }) }
            catch { $status.errors += "Replication metadata for $($dn): $($_.Exception.Message)" }
        }
        $latest = $meta | Sort-Object { [datetime]$_.changed } -Descending | Select-Object -First 1
        if ($latest) { $c.at = ([datetime]$latest.changed).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $c.dc = $latest.dc; $c.source = 'replication-metadata'; $c.attributes = @($meta | ForEach-Object { $_.attribute } | Select-Object -Unique) }
        # Which DCs to ask: the originating DC when known, otherwise every DC (creates and deletes).
        $targets = @()
        if ($latest -and $latest.dc) { $targets = @(Get-GpoReachableName $Ctx $latest.dc) }
        else { if ($null -eq $dcs) { try { $dcs = Get-GpoDomainControllers $Ctx } catch { $dcs = @($Ctx.dc) } }; $targets = @($dcs | ForEach-Object { Get-GpoReachableName $Ctx $_ }) }
        $from = if ($latest) { ([datetime]$latest.changed).ToUniversalTime().AddMinutes(-$WindowMinutes) } else { $SinceUtc.AddMinutes(-$WindowMinutes) }
        $to = if ($latest) { ([datetime]$latest.changed).ToUniversalTime().AddMinutes($WindowMinutes) } else { (Get-Date).ToUniversalTime() }
        $ids = switch ($c.kind) { 'gpo-created' { 5137, 5136 } 'gpo-deleted' { , @(5141) } 'wmi-filter-deleted' { , @(5141) } default { , @(5136) } }
        $events = @()
        foreach ($t in $targets) {
            try { $events += @(Get-GpoDsChangeEvents -Ctx $Ctx -ComputerName $t -ObjectDn $dn -FromUtc $from -ToUtc $to -Ids $ids) }
            catch { $status.errors += "Security log on $($t): $($_.Exception.Message)" }
        }
        $status.eventsRead += $events.Count
        if ($events.Count) {
            $ev = $events | Sort-Object { $_.at } -Descending | Select-Object -First 1
            $c.by = $ev.user; $c.at = $ev.at; $c.dc = $ev.dc; $c.source = "event $($ev.id)"
            $c.events = @($events | Sort-Object { $_.at } | ForEach-Object { [ordered]@{ id = $_.id; at = $_.at; user = $_.user; attribute = $_.attribute; operation = $_.operation } })
        }
    }
    $status.errors = @($status.errors | Select-Object -Unique)
    $status
}
