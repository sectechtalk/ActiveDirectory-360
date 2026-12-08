# LDAP access for the GPO module: System.DirectoryServices.Protocols (built into Windows, no RSAT).
# Every session is signed and sealed (Negotiate), so it works when DCs require LDAP signing, and takes an explicit
# credential so ad360 can run from a machine outside the domain. No WinRM anywhere.
#
# What is read:
#   groupPolicyContainer objects (CN=Policies,CN=System)   GPO metadata, version, CSEs, WMI filter link, DACL
#   domain root, every OU, every site                      gPLink (links) and gPOptions (Block Inheritance)
#   msWMI-Som objects (CN=SOM,CN=WMIPolicy,CN=System)      WMI filters
#   rootDSE highestCommittedUSN + the DC's invocationId     the restart checkpoint
#   msDS-ReplAttributeMetaData                             what changed, when, and on which DC (no auditing needed)
#   tokenGroups                                            a principal's groups, for security filtering

Set-StrictMode -Off
Add-Type -AssemblyName System.DirectoryServices.Protocols
Add-Type -AssemblyName System.DirectoryServices

function Connect-GpoLdap {
    param([Parameter(Mandatory)][string]$Server, [pscredential]$Credential, [int]$TimeoutSeconds = 120)
    $id = New-Object DirectoryServices.Protocols.LdapDirectoryIdentifier($Server, 389, $false, $false)
    if ($Credential) { $c = New-Object DirectoryServices.Protocols.LdapConnection($id, $Credential.GetNetworkCredential(), [DirectoryServices.Protocols.AuthType]::Negotiate) }
    else { $c = New-Object DirectoryServices.Protocols.LdapConnection($id); $c.AuthType = [DirectoryServices.Protocols.AuthType]::Negotiate }
    $c.SessionOptions.ProtocolVersion = 3
    $c.SessionOptions.Signing = $true
    $c.SessionOptions.Sealing = $true
    $c.SessionOptions.ReferralChasing = [DirectoryServices.Protocols.ReferralChasingOptions]::None
    $c.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
    $c.Bind()
    $c
}

$script:GpoBinaryAttrs = 'nTSecurityDescriptor', 'objectGUID', 'objectSid', 'tokenGroups', 'invocationId', 'schemaIDGUID'

# Returns one hashtable per entry: dn + each requested attribute as an array of values (strings, or byte[] for binary ones).
function Invoke-GpoLdapSearch {
    param($Conn, [string]$Base, [string]$Filter = '(objectClass=*)', [string[]]$Attrs = @(), [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree',
        [switch]$Sd, [switch]$ShowDeleted, [int]$PageSize = 500)
    $req = New-Object DirectoryServices.Protocols.SearchRequest($Base, $Filter, [DirectoryServices.Protocols.SearchScope]::$Scope, [string[]]$Attrs)
    $page = $null
    if ($Scope -ne 'Base') { $page = New-Object DirectoryServices.Protocols.PageResultRequestControl($PageSize); [void]$req.Controls.Add($page) }
    if ($Sd) { [void]$req.Controls.Add((New-Object DirectoryServices.Protocols.SecurityDescriptorFlagControl([DirectoryServices.Protocols.SecurityMasks]'Owner, Dacl'))) }
    if ($ShowDeleted) { [void]$req.Controls.Add((New-Object DirectoryServices.Protocols.ShowDeletedControl)) }
    $out = New-Object Collections.ArrayList
    while ($true) {
        try { $resp = [DirectoryServices.Protocols.SearchResponse]$Conn.SendRequest($req) }
        catch [DirectoryServices.Protocols.DirectoryOperationException] {
            if ($_.Exception.Response.ResultCode -eq [DirectoryServices.Protocols.ResultCode]::NoSuchObject) { break }
            throw
        }
        foreach ($e in $resp.Entries) {
            $o = @{ dn = $e.DistinguishedName }
            foreach ($a in $Attrs) {
                $attr = $e.Attributes[$a]
                if (-not $attr) { $o[$a] = @(); continue }
                if ($a -in $script:GpoBinaryAttrs) { $o[$a] = @($attr.GetValues([byte[]])) } else { $o[$a] = @($attr.GetValues([string])) }
            }
            [void]$out.Add($o)
        }
        if (-not $page) { break }
        $cookie = $null
        foreach ($ctl in $resp.Controls) { if ($ctl -is [DirectoryServices.Protocols.PageResultResponseControl]) { $cookie = $ctl.Cookie } }
        if (-not $cookie -or $cookie.Length -eq 0) { break }
        $page.Cookie = $cookie
    }
    , @($out.ToArray())
}

function ConvertTo-GpoGuid { param($Bytes) if ($null -eq $Bytes) { return [guid]::Empty }; New-Object Guid -ArgumentList (, [byte[]]$Bytes) }
function Get-GpoFirst { param($Entry, [string]$Attr) $v = $Entry[$Attr]; if ($v -and $v.Count) { $v[0] } else { $null } }

# "20261206101500.0Z" -> "2026-12-06T10:15:00Z"
function ConvertFrom-GpoGeneralizedTime {
    param([string]$Value)
    if ("$Value" -match '^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})') { "$($Matches[1])-$($Matches[2])-$($Matches[3])T$($Matches[4]):$($Matches[5]):$($Matches[6])Z" } else { $null }
}

# Connection context used by everything else: connection, naming contexts, the DC, its invocationId, NetBIOS name.
function New-GpoContext {
    param([Parameter(Mandatory)][string]$Server, [pscredential]$Credential)
    $conn = Connect-GpoLdap -Server $Server -Credential $Credential
    $root = (Invoke-GpoLdapSearch $conn '' -Scope Base -Attrs 'defaultNamingContext', 'configurationNamingContext', 'schemaNamingContext', 'dnsHostName', 'dsServiceName', 'highestCommittedUSN')[0]
    $dsa = (Invoke-GpoLdapSearch $conn (Get-GpoFirst $root 'dsServiceName') -Scope Base -Attrs 'invocationId')[0]
    $domainDn = Get-GpoFirst $root 'defaultNamingContext'
    $configDn = Get-GpoFirst $root 'configurationNamingContext'
    $part = (Invoke-GpoLdapSearch $conn "CN=Partitions,$configDn" -Scope OneLevel -Filter "(&(objectClass=crossRef)(nCName=$domainDn))" -Attrs 'nETBIOSName', 'dnsRoot')[0]
    $ctx = [ordered]@{
        conn         = $conn
        credential   = $Credential
        server       = $Server
        host         = $Server       # the address used to reach the DC (SMB, event log). A name that may not resolve from a non-domain machine is in .dc
        dc           = Get-GpoFirst $root 'dnsHostName'
        domainDn     = $domainDn
        configDn     = $configDn
        schemaDn     = Get-GpoFirst $root 'schemaNamingContext'
        dsServiceName = Get-GpoFirst $root 'dsServiceName'
        invocationId = (ConvertTo-GpoGuid (Get-GpoFirst $dsa 'invocationId')).ToString()
        netbios      = Get-GpoFirst $part 'nETBIOSName'
        dnsDomain    = Get-GpoFirst $part 'dnsRoot'
        sidNames     = @{}
        dsaHosts     = @{}
    }
    $ctx
}

# The name to use when connecting to a DC by SMB or RPC: the address ad360 was given for the DC it is bound to
# (from a machine outside the domain the DC's own DNS name may not resolve), otherwise the name as-is.
function Get-GpoReachableName {
    param($Ctx, [string]$Name)
    if (-not $Name) { return $Ctx.host }
    $short = ($Name -split '\.')[0]
    if ($Name -eq $Ctx.dc -or $short -eq ($Ctx.dc -split '\.')[0]) { return $Ctx.host }
    $Name
}

function Get-GpoHighestUsn {
    param($Ctx)
    [int64](Get-GpoFirst (Invoke-GpoLdapSearch $Ctx.conn '' -Scope Base -Attrs 'highestCommittedUSN')[0] 'highestCommittedUSN')
}

# Every DC's DNS name (for event log reads), from the Configuration partition.
function Get-GpoDomainControllers {
    param($Ctx)
    $ntds = Invoke-GpoLdapSearch $Ctx.conn "CN=Sites,$($Ctx.configDn)" -Filter '(objectClass=nTDSDSA)' -Attrs 'hasMasterNCs', 'msDS-hasMasterNCs'
    $out = @()
    foreach ($n in $ntds) {
        $ncs = @($n['msDS-hasMasterNCs']) + @($n['hasMasterNCs'])
        if ($ncs -notcontains $Ctx.domainDn) { continue }
        $serverDn = $n.dn.Substring($n.dn.IndexOf(',') + 1)
        $s = (Invoke-GpoLdapSearch $Ctx.conn $serverDn -Scope Base -Attrs 'dNSHostName')[0]
        $h = Get-GpoFirst $s 'dNSHostName'
        if ($h) { $out += $h }
    }
    , @($out | Sort-Object -Unique)
}

# ---------------- SIDs ----------------
function Resolve-GpoSid {
    param($Ctx, [string]$Sid)
    if ($Ctx.sidNames.Contains($Sid)) { return $Ctx.sidNames[$Sid] }
    $name = $null
    try {
        if ($Sid -match '^S-1-(1|3|5-(11|18|19|20|9|32-\d+|80-.*|113|114))') { $name = ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value }
    } catch { }
    if (-not $name) {
        try {
            $e = (Invoke-GpoLdapSearch $Ctx.conn "<SID=$Sid>" -Scope Base -Attrs 'sAMAccountName', 'name')[0]
            if ($e) { $sam = Get-GpoFirst $e 'sAMAccountName'; $name = if ($sam) { "$($Ctx.netbios)\$sam" } else { Get-GpoFirst $e 'name' } }
        } catch { }
    }
    if (-not $name) { $name = $Sid }
    $Ctx.sidNames[$Sid] = $name
    $name
}

# A principal's token: its own SID, tokenGroups (nested groups + primary group), Everyone and Authenticated Users.
function Get-GpoPrincipalToken {
    param($Ctx, [Parameter(Mandatory)][string]$Identity)
    $filter = if ($Identity -match '^(CN|OU|DC)=') { $null } else {
        $sam = ($Identity -split '\\')[-1]
        "(sAMAccountName=$($sam.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')))"
    }
    $dn = if ($filter) {
        $hit = Invoke-GpoLdapSearch $Ctx.conn $Ctx.domainDn -Filter $filter -Attrs 'distinguishedName'
        if (-not $hit.Count) { $hit = Invoke-GpoLdapSearch $Ctx.conn $Ctx.domainDn -Filter ($filter -replace '\)$', '$)') -Attrs 'distinguishedName' }   # computer: NAME$
        if (-not $hit.Count) { throw "No user or computer named '$Identity' in $($Ctx.dnsDomain)" }
        $hit[0].dn
    } else { $Identity }
    $e = (Invoke-GpoLdapSearch $Ctx.conn $dn -Scope Base -Attrs 'objectSid', 'tokenGroups', 'objectClass')[0]
    $sids = @('S-1-1-0', 'S-1-5-11')
    $own = Get-GpoFirst $e 'objectSid'
    if ($own) { $sids += (New-Object Security.Principal.SecurityIdentifier([byte[]]$own, 0)).Value }
    foreach ($b in @($e['tokenGroups'])) { $sids += (New-Object Security.Principal.SecurityIdentifier([byte[]]$b, 0)).Value }
    [ordered]@{ dn = $dn; isComputer = (@($e['objectClass']) -contains 'computer'); sids = @($sids | Select-Object -Unique) }
}

# ---------------- GPO ACL ----------------
# One entry per trustee and allow/deny, merged across ACEs the way GPMC's Delegation tab shows it.
function ConvertFrom-GpoSecurityDescriptor {
    param($Ctx, [byte[]]$Bytes)
    $sd = New-Object DirectoryServices.ActiveDirectorySecurity
    $sd.SetSecurityDescriptorBinaryForm($Bytes)
    $owner = try { $sd.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { $null }
    $R = [DirectoryServices.ActiveDirectoryRights]
    $byKey = [ordered]@{}
    foreach ($ace in $sd.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $ace.IdentityReference.Value
        $access = if ($ace.AccessControlType -eq 'Deny') { 'deny' } else { 'allow' }
        $k = "$sid|$access|$([int]$ace.IsInherited)"
        if (-not $byKey.Contains($k)) { $byKey[$k] = [ordered]@{ sid = $sid; name = (Resolve-GpoSid $Ctx $sid); access = $access; inherited = [bool]$ace.IsInherited; rightsMask = 0; applyGroupPolicy = $false; read = $false; edit = $false; full = $false } }
        $e = $byKey[$k]
        $r = $ace.ActiveDirectoryRights
        $e.rightsMask = [int64]$e.rightsMask -bor [int64]$r
        $ot = if ($ace.ObjectFlags -band [Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent) { $ace.ObjectType.ToString() } else { '' }
        if (($r -band $R::GenericAll) -eq $R::GenericAll) { $e.full = $true; $e.edit = $true; $e.read = $true; $e.applyGroupPolicy = $true }
        if ($r -band $R::ReadProperty) { $e.read = $true }
        if (($r -band $R::WriteProperty) -or (($r -band $R::GenericWrite) -eq $R::GenericWrite)) { $e.edit = $true }
        if (($r -band $R::ExtendedRight) -and ($ot -eq '' -or $ot -eq $script:GpoApplyRight)) { $e.applyGroupPolicy = $true }
    }
    $acl = foreach ($e in $byKey.Values) {
        $m = [DirectoryServices.ActiveDirectoryRights][int64]$e.rightsMask
        $e.rights = "$m"
        $e.permission = if ($e.access -eq 'deny') { if ($e.applyGroupPolicy) { 'Deny Apply Group Policy' } else { "Deny $m" } }
        elseif ($e.full -or (($m -band $R::WriteDacl) -and ($m -band $R::Delete) -and $e.edit)) { 'Edit settings, delete, modify security' }
        elseif ($e.edit) { 'Edit settings' }
        elseif ($e.read -and $e.applyGroupPolicy) { 'Read and Apply (security filtering)' }
        elseif ($e.read) { 'Read' }
        else { 'Custom' }
        $e.Remove('rightsMask'); $e.Remove('full')
        $e
    }
    [ordered]@{ owner = $owner; ownerName = if ($owner) { Resolve-GpoSid $Ctx $owner } else { $null }; acl = @($acl | Sort-Object { $_.name }) }
}

# ---------------- GPOs, links, WMI filters ----------------
$script:GpoGpcAttrs = 'cn', 'displayName', 'gPCFileSysPath', 'versionNumber', 'flags', 'gPCWQLFilter', 'gPCMachineExtensionNames', 'gPCUserExtensionNames',
'whenCreated', 'whenChanged', 'uSNChanged', 'objectGUID', 'nTSecurityDescriptor', 'isDeleted'

function ConvertFrom-GpoGpcEntry {
    param($Ctx, $E)
    $guid = (Get-GpoFirst $E 'cn')
    if ($guid) { $guid = $guid.ToUpperInvariant() }
    $ver = [int64](Get-GpoFirst $E 'versionNumber')
    $flags = [int](Get-GpoFirst $E 'flags')
    $sd = Get-GpoFirst $E 'nTSecurityDescriptor'
    $acl = if ($sd) { ConvertFrom-GpoSecurityDescriptor $Ctx $sd } else { @{ owner = $null; ownerName = $null; acl = @() } }
    [ordered]@{
        guid              = $guid
        dn                = $E.dn
        objectGuid        = (ConvertTo-GpoGuid (Get-GpoFirst $E 'objectGUID')).ToString()
        name              = Get-GpoFirst $E 'displayName'
        description       = $null                # GPO.cmt in SYSVOL, filled by the SYSVOL reader
        created           = ConvertFrom-GpoGeneralizedTime (Get-GpoFirst $E 'whenCreated')
        modified          = ConvertFrom-GpoGeneralizedTime (Get-GpoFirst $E 'whenChanged')
        versionNumber     = $ver
        version           = ConvertFrom-GpoVersion $ver
        flags             = $flags
        userEnabled       = -not [bool]($flags -band 1)
        computerEnabled   = -not [bool]($flags -band 2)
        wmiFilter         = ConvertFrom-GpoWqlFilterRef (Get-GpoFirst $E 'gPCWQLFilter')
        fileSysPath       = Get-GpoFirst $E 'gPCFileSysPath'
        machineExtensions = ConvertFrom-GpoExtensionNames (Get-GpoFirst $E 'gPCMachineExtensionNames')
        userExtensions    = ConvertFrom-GpoExtensionNames (Get-GpoFirst $E 'gPCUserExtensionNames')
        owner             = $acl.ownerName
        acl               = @($acl.acl)
        usn               = [int64](Get-GpoFirst $E 'uSNChanged')
        sysvolVersion     = $null
        sysvolInSync      = $null
        settings          = @()
        files             = @()
    }
}

function Get-GpoContainers {
    param($Ctx, [string]$Dn)
    $base = if ($Dn) { $Dn } else { "CN=Policies,CN=System,$($Ctx.domainDn)" }
    $scope = if ($Dn) { 'Base' } else { 'OneLevel' }
    $out = @{}
    foreach ($e in (Invoke-GpoLdapSearch $Ctx.conn $base -Scope $scope -Filter '(objectClass=groupPolicyContainer)' -Attrs $script:GpoGpcAttrs -Sd)) {
        $g = ConvertFrom-GpoGpcEntry $Ctx $e
        if ($g.guid) { $out[$g.guid] = $g }
    }
    $out
}

function Get-GpoSoms {
    param($Ctx)
    $attrs = 'name', 'gPLink', 'gPOptions', 'uSNChanged', 'objectGUID'
    $soms = @()
    $mk = {
        param($e, [string]$type)
        [ordered]@{
            dn               = $e.dn
            type             = $type
            name             = Get-GpoFirst $e 'name'
            blockInheritance = [bool](([int](Get-GpoFirst $e 'gPOptions')) -band 1)
            links            = ConvertFrom-GpoLink (Get-GpoFirst $e 'gPLink')
            usn              = [int64](Get-GpoFirst $e 'uSNChanged')
        }
    }
    foreach ($e in (Invoke-GpoLdapSearch $Ctx.conn $Ctx.domainDn -Scope Base -Attrs $attrs)) { $soms += & $mk $e 'domain' }
    foreach ($e in (Invoke-GpoLdapSearch $Ctx.conn $Ctx.domainDn -Filter '(objectClass=organizationalUnit)' -Attrs $attrs)) { $soms += & $mk $e 'ou' }
    foreach ($e in (Invoke-GpoLdapSearch $Ctx.conn "CN=Sites,$($Ctx.configDn)" -Scope OneLevel -Filter '(objectClass=site)' -Attrs $attrs)) { $soms += & $mk $e 'site' }
    , @($soms | Sort-Object { $_.type -ne 'domain' }, { $_.type }, { $_.dn.Length }, { $_.dn })
}

function Get-GpoWmiFilters {
    param($Ctx)
    $out = @{}
    $attrs = 'msWMI-ID', 'msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2', 'msWMI-Author', 'msWMI-CreationDate', 'msWMI-ChangeDate', 'uSNChanged'
    foreach ($e in (Invoke-GpoLdapSearch $Ctx.conn "CN=SOM,CN=WMIPolicy,CN=System,$($Ctx.domainDn)" -Scope OneLevel -Filter '(objectClass=msWMI-Som)' -Attrs $attrs)) {
        $id = "$(Get-GpoFirst $e 'msWMI-ID')".ToUpperInvariant()
        if (-not $id) { continue }
        $out[$id] = [ordered]@{
            id          = $id
            dn          = $e.dn
            name        = Get-GpoFirst $e 'msWMI-Name'
            description = Get-GpoFirst $e 'msWMI-Parm1'
            queries     = ConvertFrom-GpoWmiQueries (Get-GpoFirst $e 'msWMI-Parm2')
            author      = Get-GpoFirst $e 'msWMI-Author'
            created     = ConvertFrom-GpoGeneralizedTime (Get-GpoFirst $e 'msWMI-CreationDate')
            changed     = ConvertFrom-GpoGeneralizedTime (Get-GpoFirst $e 'msWMI-ChangeDate')
            usn         = [int64](Get-GpoFirst $e 'uSNChanged')
        }
    }
    $out
}

# Objects of interest written since a USN (on this DC). Deleted objects included.
function Get-GpoChangedSince {
    param($Ctx, [int64]$Usn)
    $f = "(&(uSNChanged>=$($Usn + 1))(|(objectClass=groupPolicyContainer)(objectClass=organizationalUnit)(objectClass=domainDNS)(objectClass=msWMI-Som)))"
    $attrs = 'objectClass', 'objectGUID', 'isDeleted', 'uSNChanged', 'cn', 'lastKnownParent'
    $d = Invoke-GpoLdapSearch $Ctx.conn $Ctx.domainDn -Filter $f -Attrs $attrs -ShowDeleted
    $s = Invoke-GpoLdapSearch $Ctx.conn "CN=Sites,$($Ctx.configDn)" -Filter "(&(uSNChanged>=$($Usn + 1))(objectClass=site))" -Attrs $attrs -ShowDeleted
    $out = foreach ($e in (@($d) + @($s))) {
        $cls = @($e['objectClass'])
        [ordered]@{
            dn         = $e.dn
            class      = if ($cls -contains 'groupPolicyContainer') { 'gpo' } elseif ($cls -contains 'msWMI-Som') { 'wmi' } else { 'som' }
            objectGuid = (ConvertTo-GpoGuid (Get-GpoFirst $e 'objectGUID')).ToString()
            deleted    = "$(Get-GpoFirst $e 'isDeleted')" -eq 'TRUE'
            usn        = [int64](Get-GpoFirst $e 'uSNChanged')
        }
    }
    , @($out)
}

# ---------------- replication metadata ----------------
function Get-GpoDsaHost {
    param($Ctx, [string]$DsaDn)
    if (-not $DsaDn) { return $null }
    if ($Ctx.dsaHosts.Contains($DsaDn)) { return $Ctx.dsaHosts[$DsaDn] }
    $h = $null
    if ($DsaDn -notmatch '\\0ADEL:') {
        try { $serverDn = $DsaDn.Substring($DsaDn.IndexOf(',') + 1); $h = Get-GpoFirst (Invoke-GpoLdapSearch $Ctx.conn $serverDn -Scope Base -Attrs 'dNSHostName')[0] 'dNSHostName' } catch { }
    }
    if (-not $h -and $DsaDn -match '^CN=NTDS Settings,CN=([^,]+),') { $h = $Matches[1] }
    $Ctx.dsaHosts[$DsaDn] = $h
    $h
}

# Per attribute: when it last changed (originating time), on which DC, how many times (version).
function Get-GpoReplMetadata {
    param($Ctx, [string]$Dn, [string[]]$Attributes)
    $e = Invoke-GpoLdapSearch $Ctx.conn $Dn -Scope Base -Attrs 'msDS-ReplAttributeMetaData' -ShowDeleted
    if (-not $e.Count) { return }
    $out = @()
    foreach ($x in @($e[0]['msDS-ReplAttributeMetaData'])) {
        $get = { param($tag) if ($x -match "<$tag>([^<]*)</$tag>") { $Matches[1] } else { $null } }
        $attr = & $get 'pszAttributeName'
        if ($Attributes -and $attr -notin $Attributes) { continue }
        $dsa = & $get 'pszLastOriginatingDsaDN'
        $out += [ordered]@{
            attribute = $attr
            version   = [int](& $get 'dwVersion')
            changed   = & $get 'ftimeLastOriginatingChange'
            dsaDn     = $dsa
            dc        = Get-GpoDsaHost $Ctx $dsa
            usn       = [int64](& $get 'usnOriginatingChange')
        }
    }
    $out   # unrolled: callers pipe it
}

# ---------------- change notifications ----------------
# Registers an LDAP change notification (LDAP_SERVER_NOTIFICATION_OID) on a naming context. The DC pushes every
# change in that partition; Read-GpoNotification returns the ones since the last call. Poll it; nothing blocks.
function Start-GpoNotification {
    param($Ctx, [string]$BaseDn, [int]$Minutes = 30)
    $conn = Connect-GpoLdap -Server $Ctx.server -Credential $Ctx.credential -TimeoutSeconds ($Minutes * 60 + 60)
    $req = New-Object DirectoryServices.Protocols.SearchRequest($BaseDn, '(objectClass=*)', [DirectoryServices.Protocols.SearchScope]::Subtree, [string[]]@('objectClass', 'uSNChanged', 'isDeleted'))
    [void]$req.Controls.Add((New-Object DirectoryServices.Protocols.DirectoryNotificationControl))
    [void]$req.Controls.Add((New-Object DirectoryServices.Protocols.ShowDeletedControl))
    $ar = $conn.BeginSendRequest($req, [TimeSpan]::FromMinutes($Minutes), [DirectoryServices.Protocols.PartialResultProcessing]::ReturnPartialResults, $null, $null)
    [ordered]@{ conn = $conn; request = $req; async = $ar; base = $BaseDn; started = Get-Date }
}

function Read-GpoNotification {
    param($Notification)
    $hits = @()
    $res = $Notification.conn.GetPartialResults($Notification.async)
    if ($res) {
        foreach ($e in $res) {
            if ($e -isnot [DirectoryServices.Protocols.SearchResultEntry]) { continue }
            $cls = @(); $a = $e.Attributes['objectClass']; if ($a) { $cls = @($a.GetValues([string])) }
            $hits += [ordered]@{ dn = $e.DistinguishedName; classes = $cls }
        }
    }
    , $hits
}

function Stop-GpoNotification {
    param($Notification)
    if (-not $Notification) { return }
    try { $Notification.conn.Abort($Notification.async) } catch { }
    try { $Notification.conn.Dispose() } catch { }
}

# True for the changes the GPO module cares about.
function Test-GpoRelevantChange {
    param($Hit)
    $c = @($Hit.classes)
    ($c -contains 'groupPolicyContainer') -or ($c -contains 'organizationalUnit') -or ($c -contains 'domainDNS') -or ($c -contains 'msWMI-Som') -or ($c -contains 'site')
}
