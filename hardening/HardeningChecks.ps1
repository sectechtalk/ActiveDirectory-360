<#
  AD hardening checks. READ-ONLY: nothing in this file changes AD, GPOs or any machine.

  Ownership: detection belongs to HeatMap 360. This file is self-contained (Windows PowerShell 5.1, nothing to
  install: no RSAT module) so HeatMap 360 can vendor it as-is. ad360 dot-sources the same file so its
  remediation preview always shows the same "current vs target" that HeatMap 360 reports.

  No PowerShell remoting / WinRM. Everything is read over:
    - LDAP 389, signed and sealed, through System.DirectoryServices (-Server / -Credential)
    - SMB 445: remote registry (winreg pipe), service control (svcctl pipe, sc.exe), SYSVOL files
    - Remote Event Log RPC when the DC allows it, otherwise WMI over DCOM (DCs only) for the
      Directory Service and System logs. The Security log is only read through Remote Event Log RPC.
  It works from a machine that is not joined to the domain: pass -Server <DC> -Credential <domain admin>.

  Usage:
    . .\HardeningChecks.ps1
    $ctx = Get-AdhContext -Server dc01.contoso.example -Credential (Get-Credential) -ProbeMembers
    Invoke-AdhChecks -Context $ctx | Format-Table id, status, current

  Sources:
    - Spencer Alessi, "How to Harden Active Directory to Prevent Cyber Attacks" (offsec.blog, 2024) and
      "7 ways to harden Active Directory" (x.com/techspence, 2026-12-01)
    - Jerry Devore, Microsoft "Active Directory Hardening Series" (NTLMv1, LDAP signing, channel binding, RC4)
    - Microsoft KB4520412 / ADV190023 (LDAP), KB5073381 / CVE-2026-20833 (Kerberos RC4)
#>
Set-StrictMode -Off

$script:AdhVersion = '2.2.0'
$script:AdhConn = @{ server = $null; credential = $null; smb = @{} }

if (-not ('AdhNet.Mpr' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace AdhNet {
  public static class Mpr {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class NETRESOURCE { public int dwScope; public int dwType; public int dwDisplayType; public int dwUsage; public string lpLocalName; public string lpRemoteName; public string lpComment; public string lpProvider; }
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(NETRESOURCE r, string password, string user, int flags);
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
    public static int Connect(string unc, string user, string password) { var r = new NETRESOURCE(); r.dwType = 0; r.lpRemoteName = unc; return WNetAddConnection2(r, password, user, 0); }
    public static int Disconnect(string unc) { return WNetCancelConnection2(unc, 0, true); }
  }
}
'@
}

# Use a DC and (optionally) explicit credentials for everything that follows.
function Set-AdhConnection {
    param([string]$Server, [pscredential]$Credential)
    $script:AdhConn.server = $Server; $script:AdhConn.credential = $Credential
    foreach ($k in '*-AD*:Server', '*-AD*:Credential', 'Get-WinEvent:Credential', 'Update-LapsADSchema:Credential', 'Set-LapsADComputerSelfPermission:Credential') { $global:PSDefaultParameterValues.Remove($k) }
    if ($Server) { $global:PSDefaultParameterValues['*-AD*:Server'] = $Server }
    if ($Credential) { foreach ($k in '*-AD*:Credential', 'Get-WinEvent:Credential', 'Update-LapsADSchema:Credential', 'Set-LapsADComputerSelfPermission:Credential') { $global:PSDefaultParameterValues[$k] = $Credential } }
}

# Open an authenticated SMB session (IPC$) to a host, so remote registry, sc.exe and SYSVOL use the credential.
# Without -Credential the current Windows sign-in is used and nothing is opened.
function Connect-AdhSmb {
    param([string]$ComputerName)
    $c = $script:AdhConn.credential
    if (-not $c -or $script:AdhConn.smb[$ComputerName]) { return }
    $n = $c.GetNetworkCredential()
    $user = if ($n.Domain) { "$($n.Domain)\$($n.UserName)" } else { $n.UserName }
    $rc = [AdhNet.Mpr]::Connect("\\$ComputerName\IPC$", $user, $n.Password)
    if ($rc -ne 0 -and $rc -ne 1219) { throw "SMB sign-in to $ComputerName failed (Win32 error $rc)" }
    $script:AdhConn.smb[$ComputerName] = $true
}
function Disconnect-AdhSmb { foreach ($h in @($script:AdhConn.smb.Keys)) { [void][AdhNet.Mpr]::Disconnect("\\$h\IPC$") }; $script:AdhConn.smb = @{} }

function Test-AdhPort {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 1200)
    $c = New-Object Net.Sockets.TcpClient
    try { $ar = $c.BeginConnect($HostName, $Port, $null, $null); $ok = $ar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $c.Connected; if ($ok) { $c.EndConnect($ar) }; $ok } catch { $false } finally { $c.Close() }
}

# Remote registry over SMB (needs the Remote Registry service, which Windows Server starts on demand).
function Open-AdhRegistry { param([string]$ComputerName) Connect-AdhSmb $ComputerName; [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $ComputerName) }
function Get-AdhReg {
    param($Hive, [string]$SubKey, [string]$Name)
    $k = $Hive.OpenSubKey($SubKey); if (-not $k) { return $null }
    try { $k.GetValue($Name, $null) } finally { $k.Close() }
}
# Service state over SMB (svcctl), parsed from sc.exe.
function Get-AdhService {
    param([string]$ComputerName, [string]$Name)
    Connect-AdhSmb $ComputerName
    $q = (sc.exe "\\$ComputerName" query $Name) -join "`n"
    $c = (sc.exe "\\$ComputerName" qc $Name) -join "`n"
    $state = if ($q -match 'STATE\s+:\s+\d+\s+(\w+)') { $Matches[1] } else { 'UNKNOWN' }
    $start = if ($c -match 'START_TYPE\s+:\s+\d+\s+(\w+)') { $Matches[1] } else { 'UNKNOWN' }
    [pscustomobject]@{
        status = @{ RUNNING = 'Running'; STOPPED = 'Stopped'; START_PENDING = 'StartPending'; STOP_PENDING = 'StopPending' }[$state]
        startType = @{ AUTO_START = 'Automatic'; DEMAND_START = 'Manual'; DISABLED = 'Disabled'; BOOT_START = 'Boot'; SYSTEM_START = 'System' }[$start]
        raw = "$state/$start"
    }
}

# Event log reads for a DC. Tries Remote Event Log RPC (fast XPath, includes the Security log);
# falls back to WMI over DCOM for the Directory Service and System logs only.
function Get-AdhDcEvents {
    param([string]$ComputerName, [int]$Days)
    $since = (Get-Date).AddDays(-$Days); $ms = [int64]$Days * 86400000
    $ev = [ordered]@{ days = $Days; via = $null; securityReadable = $false; note = $null }
    function EvData($e) { $h = @{}; foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $h[[string]$d.Name] = [string]$d.'#text' }; $h }
    $rpc = $true
    try { [void](Get-WinEvent -ComputerName $ComputerName -LogName 'Directory Service' -MaxEvents 1 -ErrorAction Stop) } catch { if ($_.Exception.Message -match 'RPC server|unavailable|endpoint') { $rpc = $false } }
    $ds = @(); $sys = @()
    if ($rpc) {
        $ev.via = 'Remote Event Log RPC'
        $ds = @(Get-WinEvent -ComputerName $ComputerName -FilterHashtable @{ LogName = 'Directory Service'; Id = 2887, 2889, 3039, 3074, 3075; StartTime = $since } -MaxEvents 1500 -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ id = $_.Id; at = $_.TimeCreated; p = @($_.Properties | ForEach-Object { "$($_.Value)" }) } })
        $sys = @(Get-WinEvent -ComputerName $ComputerName -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kerberos-Key-Distribution-Center'; Id = 201, 202, 203, 204, 205, 206, 207, 208, 209; StartTime = $since } -MaxEvents 300 -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ id = $_.Id } })
        try {
            $x1 = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='LmPackageName']='NTLM V1']]"
            $n1 = @(Get-WinEvent -ComputerName $ComputerName -LogName Security -FilterXPath $x1 -MaxEvents 200 -ErrorAction Stop)
            $ev.securityReadable = $true
        } catch { if ($_.Exception.Message -match 'No events') { $n1 = @(); $ev.securityReadable = $true } else { $ev.note = "Security log not readable: $($_.Exception.Message)" } }
        if ($ev.securityReadable) {
            $ev.ntlmV1Logons = $n1.Count
            $ev.ntlmV1Sources = @($n1 | ForEach-Object { $d = EvData $_; "$($d['WorkstationName']) / $($d['IpAddress']) as $($d['TargetDomainName'])\$($d['TargetUserName'])" } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { [ordered]@{ source = $_.Name; logons = $_.Count } })
            $xr = "*[System[(EventID=4769 or EventID=4768) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='TicketEncryptionType']='0x17' or Data[@Name='TicketEncryptionType']='0x18']]"
            $r = @(Get-WinEvent -ComputerName $ComputerName -LogName Security -FilterXPath $xr -MaxEvents 300 -ErrorAction SilentlyContinue)
            $ev.rc4Tickets = $r.Count
            $ev.rc4Accounts = @($r | ForEach-Object { $d = EvData $_; if ($_.Id -eq 4769) { "service $($d['ServiceName']) for $($d['TargetUserName']) from $($d['IpAddress'])" } else { "TGT for $($d['TargetUserName']) from $($d['IpAddress'])" } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { [ordered]@{ ticket = $_.Name; count = $_.Count } })
        }
    } else {
        $ev.via = 'WMI over DCOM'
        $ev.note = 'Remote Event Log Management is blocked by the DC firewall, so the Security log (NTLMv1 logons, RC4 tickets) was not read. Directory Service and System logs were read over WMI.'
        try {
            $opt = New-CimSessionOption -Protocol Dcom
            $sess = if ($script:AdhConn.credential) { New-CimSession -ComputerName $ComputerName -SessionOption $opt -Credential $script:AdhConn.credential -OperationTimeoutSec 60 -ErrorAction Stop } else { New-CimSession -ComputerName $ComputerName -SessionOption $opt -OperationTimeoutSec 60 -ErrorAction Stop }
            $t = [Management.ManagementDateTimeConverter]::ToDmtfDateTime($since)
            $ds = @(Get-CimInstance -CimSession $sess -ClassName Win32_NTLogEvent -Filter "Logfile='Directory Service' AND TimeWritten >= '$t' AND (EventCode=2887 OR EventCode=2889 OR EventCode=3039 OR EventCode=3074 OR EventCode=3075)" -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ id = [int]$_.EventCode; at = $_.TimeGenerated; p = @($_.InsertionStrings) } } | Sort-Object at -Descending)
            $sys = @(Get-CimInstance -CimSession $sess -ClassName Win32_NTLogEvent -Filter "Logfile='System' AND TimeWritten >= '$t' AND EventCode >= 201 AND EventCode <= 209 AND SourceName LIKE '%Key-Distribution%'" -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ id = [int]$_.EventCode } })
            Remove-CimSession $sess
        } catch { $ev.note = "No event log access (RPC and WMI both blocked): $($_.Exception.Message)"; $ev.via = $null }
    }
    $e2887 = @($ds | Where-Object id -eq 2887 | Sort-Object at -Descending)
    $ev.ldapUnsignedSummaries = $e2887.Count
    $ev.ldapUnsignedLatest = if ($e2887.Count) { [ordered]@{ at = ([datetime]$e2887[0].at).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); simpleNoTls = [int]"$($e2887[0].p[0])"; saslNoSigning = [int]"$($e2887[0].p[1])" } } else { $null }
    $ev.ldapUnsignedClients = @($ds | Where-Object id -eq 2889 | Group-Object { "$(("$($_.p[0])" -split ':')[0]) | $($_.p[1])" } | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object { [ordered]@{ client = $_.Name; binds = $_.Count } })
    $ev.channelBindingFailures = @($ds | Where-Object id -eq 3039).Count
    $ev.channelBindingWouldFail = @($ds | Where-Object { $_.id -in 3074, 3075 }).Count
    $ev.kdcRc4AuditEvents = $sys.Count
    $ev.kdcRc4AuditById = @($sys | Group-Object id | ForEach-Object { [ordered]@{ id = [int]$_.Name; count = $_.Count } })
    $ev
}

# Everything the checks need from one machine, read over SMB (registry, services) and, for DCs, event logs.
function Get-AdhFacts {
    param([string]$ComputerName, [bool]$IsDc, [int]$Days = 7)
    $short = ($ComputerName -split '\.')[0].ToUpperInvariant()
    try {
        $hk = Open-AdhRegistry $ComputerName
    } catch { return [pscustomobject]@{ name = $short; isDc = $IsDc; error = "remote registry over SMB: $($_.Exception.InnerException.Message)$($_.Exception.Message)" } }
    try {
        $cv = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $build = [int]"$(Get-AdhReg $hk $cv 'CurrentBuild')"
        $f = [ordered]@{ name = $short; fqdn = $ComputerName; isDc = $IsDc; os = Get-AdhReg $hk $cv 'ProductName'; build = $build; error = $null }
        $lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
        $srv = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $wks = 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
        $dns = 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
        $f.reg = [ordered]@{
            LmCompatibilityLevel   = Get-AdhReg $hk $lsa 'LmCompatibilityLevel'
            NoLMHash               = Get-AdhReg $hk $lsa 'NoLMHash'
            SrvRequireSigning      = Get-AdhReg $hk $srv 'RequireSecuritySignature'
            WksRequireSigning      = Get-AdhReg $hk $wks 'RequireSecuritySignature'
            SMB1                   = Get-AdhReg $hk $srv 'SMB1'
            EnableMulticast        = Get-AdhReg $hk $dns 'EnableMulticast'
            EnableNetbios          = Get-AdhReg $hk $dns 'EnableNetbios'
            LapsGpoBackupDirectory = Get-AdhReg $hk 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' 'BackupDirectory'
            LapsCspBackupDirectory = Get-AdhReg $hk 'SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'
            LegacyLapsEnabled      = Get-AdhReg $hk 'SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
        }
        # SCHANNEL protocol switches. Absent = the Windows default, which still allows TLS 1.0 and 1.1.
        $sch = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
        $f.tls = [ordered]@{}
        foreach ($v in 'TLS 1.0', 'TLS 1.1') { foreach ($r in 'Server', 'Client') { $f.tls["$v $r"] = [ordered]@{ Enabled = Get-AdhReg $hk "$sch\$v\$r" 'Enabled'; DisabledByDefault = Get-AdhReg $hk "$sch\$v\$r" 'DisabledByDefault' } } }
        $svcs = $hk.OpenSubKey('SYSTEM\CurrentControlSet\Services')
        $srv1 = [bool]$svcs.OpenSubKey('srv'); $cli1 = [bool]$svcs.OpenSubKey('mrxsmb10')
        $f.smb1FeatureInstalled = $srv1 -or $cli1
        # Registry value absent = Windows default. Windows 11 24H2 / Server 2025 (build 26100+) require client signing by default; servers only on DCs.
        $f.smb = [ordered]@{
            serverSmb1 = $srv1 -and ($f.reg.SMB1 -ne 0)
            serverRequireSigning = if ($null -ne $f.reg.SrvRequireSigning) { $f.reg.SrvRequireSigning -eq 1 } else { $false }
            clientRequireSigning = if ($null -ne $f.reg.WksRequireSigning) { $f.reg.WksRequireSigning -eq 1 } else { $build -ge 26100 }
        }
        $nb = $hk.OpenSubKey('SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces')
        $f.netbiosAdapters = @(foreach ($n in @($nb.GetSubKeyNames())) {
                $g = $n -replace '^Tcpip_', ''
                $ips = @(@(Get-AdhReg $hk "SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" 'IPAddress') + @(Get-AdhReg $hk "SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" 'DhcpIPAddress') | Where-Object { $_ -and $_ -ne '0.0.0.0' })
                if ($ips.Count) { [ordered]@{ adapter = "$g ($($ips -join ', '))"; option = [int]"$(Get-AdhReg $hk "SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\$n" 'NetbiosOptions')" } }
            })
        if ($IsDc) {
            $ntds = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
            $kdc = 'SYSTEM\CurrentControlSet\Services\Kdc'
            $f.dc = [ordered]@{
                LDAPServerIntegrity            = Get-AdhReg $hk $ntds 'LDAPServerIntegrity'
                LdapEnforceChannelBinding      = Get-AdhReg $hk $ntds 'LdapEnforceChannelBinding'
                LdapInterfaceDiagLevel         = Get-AdhReg $hk 'SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' '16 LDAP Interface Events'
                DefaultDomainSupportedEncTypes = Get-AdhReg $hk $kdc 'DefaultDomainSupportedEncTypes'
                RC4DefaultDisablementPhase     = Get-AdhReg $hk $kdc 'RC4DefaultDisablementPhase'
                PolicySupportedEncryptionTypes = Get-AdhReg $hk 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes'
                ldapsListening                 = Test-AdhPort -HostName $ComputerName -Port 636
            }
            $sp = Get-AdhService $ComputerName 'Spooler'
            $pk = $hk.OpenSubKey('SYSTEM\CurrentControlSet\Control\Print\Printers')
            $shared = @(if ($pk) { foreach ($p in $pk.GetSubKeyNames()) { if ([int]"$(Get-AdhReg $hk "SYSTEM\CurrentControlSet\Control\Print\Printers\$p" 'Attributes')" -band 8) { $p } } })
            $f.spooler = [ordered]@{ status = $sp.status; startType = $sp.startType; sharedPrinters = $shared.Count }
            $f.events = Get-AdhDcEvents -ComputerName $ComputerName -Days $Days
        }
        [pscustomobject]$f
    } catch { [pscustomobject]@{ name = $short; isDc = $IsDc; error = $_.Exception.Message } }
    finally { $hk.Close() }
}

# Collect everything the checks need in one pass. Read-only.
# -Server / -Credential let it run from a machine that is not joined to the domain.
# ---------------- LDAP (System.DirectoryServices, built into Windows; no RSAT module) ----------------
# Every directory read goes through Find-AdhLdap. It signs and seals the LDAP session (so it works when the DCs
# require LDAP signing) and uses -Credential when one was given, so it works from a machine outside the domain.
function Get-AdhLdapServer {
    if ($script:AdhConn.server) { return $script:AdhConn.server }
    if ($env:USERDNSDOMAIN) { return $env:USERDNSDOMAIN.ToLowerInvariant() }
    throw 'This computer is not in a domain. Pass -Server <domain controller> and -Credential <DOMAIN\user>.'
}
function Get-AdhLdapEntry {
    param([string]$Dn, [string]$Server)
    if (-not $Server) { $Server = Get-AdhLdapServer }
    $path = if ($Dn) { "LDAP://$Server/$($Dn.Replace('/', '\/'))" } else { "LDAP://$Server" }
    $auth = [DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing'
    $c = $script:AdhConn.credential
    if ($c) { New-Object DirectoryServices.DirectoryEntry($path, $c.UserName, $c.GetNetworkCredential().Password, $auth) }
    else { $e = New-Object DirectoryServices.DirectoryEntry($path); $e.AuthenticationType = $auth; $e }   # not ($path, $null, $null): PowerShell passes "" and the bind becomes anonymous
}
function ConvertTo-AdhLdapValue { param([string]$Value) $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace("`0", '\00') }
function ConvertTo-AdhDnsName { param([string]$Dn) (($Dn -split ',') | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) }) -join '.' }

$script:AdhLdapDefault = 'distinguishedName', 'name', 'sAMAccountName', 'objectClass', 'userAccountControl', 'objectSid'
# Attributes that always come back as an array, even with one value.
$script:AdhLdapMulti = 'objectClass', 'member', 'memberOf', 'servicePrincipalName', 'certificateTemplates', 'pKIExtendedKeyUsage', 'msDS-EnabledFeatureBL',
'cACertificate', 'pKIDefaultCSPs', 'msPKI-Certificate-Application-Policy', 'msPKI-Supersede-Templates', 'msPKI-RA-Application-Policies', 'pKICriticalExtensions'
function Find-AdhLdap {
    param([string]$Base, [string]$Filter = '(objectClass=*)', [string[]]$Props = @(), [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree', [switch]$Acl, [string]$Server)
    $ds = New-Object DirectoryServices.DirectorySearcher((Get-AdhLdapEntry -Dn $Base -Server $Server), $Filter)
    $ds.SearchScope = $Scope; $ds.PageSize = 500
    if ($Acl) { $ds.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl }
    $all = @($script:AdhLdapDefault + $Props | Select-Object -Unique)
    foreach ($p in $all) { [void]$ds.PropertiesToLoad.Add($p) }
    $res = $ds.FindAll()
    try {
        foreach ($r in $res) {
            $o = [ordered]@{}
            foreach ($p in $all) {
                $v = $r.Properties[$p.ToLowerInvariant()]
                $val = if (-not $v -or $v.Count -eq 0) { $null } elseif ($v.Count -eq 1 -and $p -notin $script:AdhLdapMulti) { $v[0] } else { @($v) }
                switch ($p) {
                    { $_ -in 'objectSid' } { if ($val) { $val = New-Object Security.Principal.SecurityIdentifier([byte[]]$val, 0) } }
                    { $_ -in 'pwdLastSet', 'lastLogonTimestamp' } { $val = if ($val -and [int64]$val -gt 0 -and [int64]$val -lt [int64]::MaxValue) { [DateTime]::FromFileTime([int64]$val) } else { $null } }
                    { $_ -in 'whenCreated', 'whenChanged' } { if ($val) { $val = [DateTime]::SpecifyKind($val, 'Utc').ToLocalTime() } }
                    'nTSecurityDescriptor' { if ($val) { $sd = New-Object DirectoryServices.ActiveDirectorySecurity; $sd.SetSecurityDescriptorBinaryForm([byte[]]$val); $val = $sd } }
                }
                $o[$p] = $val
            }
            # The same names the ActiveDirectory module uses, so the checks read either kind of object.
            $uac = if ($null -ne $o.userAccountControl) { [int]$o.userAccountControl } else { $null }
            $o.objectClass = @($o.objectClass)[-1]
            $o.SID = $o.objectSid
            if ($null -ne $uac) { $o.Enabled = -not ($uac -band 2); $o.AccountNotDelegated = [bool]($uac -band 0x100000) }
            if ($o.Contains('pwdLastSet')) { $o.PasswordLastSet = $o.pwdLastSet }
            if ($o.Contains('lastLogonTimestamp')) { $o.LastLogonDate = $o.lastLogonTimestamp }
            if ($o.Contains('dNSHostName')) { $o.HostName = $o.dNSHostName }
            [pscustomobject]$o
        }
    } finally { $res.Dispose(); $ds.Dispose() }
}
$script:AdhUserFilter = '(sAMAccountType=805306368)'

function Find-AdhGroupBySid {
    param($Ctx, [string]$Sid, [string[]]$Props = @())
    $g = @(Find-AdhLdap -Base $Ctx.root -Filter "(objectSid=$Sid)" -Props $Props)[0]
    if (-not $g -and $Ctx.forestRootNc -ne $Ctx.root) { $g = @(Find-AdhLdap -Base $Ctx.forestRootNc -Server $Ctx.forest.RootDomain -Filter "(objectSid=$Sid)" -Props $Props)[0] }
    if (-not $g) { throw "group $Sid not found" }
    $g
}

# ---------------- AD CS crypto (LDAP + remote registry on the CA; read-only) ----------------
# NSA PP-26-4956 / CNSA 2.0 floor for classical keys: RSA 3072 or P-384. ML-DSA (FIPS 204) is the PQC signature algorithm AD CS
# supports (Windows Server 2025 + KB5087539; clients Windows 11 24H2/25H2 + KB5067036).
$script:AdhRsaMin = 3072
$script:AdhWeakHashes = 'SHA1', 'MD5', 'MD4', 'MD2'
$script:AdhMlDsaOids = @{ '2.16.840.1.101.3.4.3.17' = 'ML-DSA-44'; '2.16.840.1.101.3.4.3.18' = 'ML-DSA-65'; '2.16.840.1.101.3.4.3.19' = 'ML-DSA-87' }
$script:AdhCaTemplates = 'CA', 'SubCA', 'CrossCA'

# One certificate (DER) -> algorithm, size, signature hash, expiry. Works for ML-DSA certificates even where .NET cannot load the key.
function Get-AdhCertInfo {
    param([byte[]]$Der)
    if (-not $Der -or -not $Der.Length) { return }
    $hex = [BitConverter]::ToString($Der).Replace('-', '')
    $i = [ordered]@{ subject = $null; thumbprint = $null; notAfter = $null; keyAlg = 'unknown'; keyBits = $null; curve = $null; sigAlg = $null; sigHash = $null; ekus = $null; template = $null; issues = @() }
    # ML-DSA OIDs 2.16.840.1.101.3.4.3.17-19 are DER 06 09 60 86 48 01 65 03 04 03 11..13
    foreach ($n in 17, 18, 19) { if ($hex.Contains('0609608648016503040' + '3' + ('{0:X2}' -f $n))) { $i.keyAlg = 'ML-DSA'; $i.curve = $script:AdhMlDsaOids["2.16.840.1.101.3.4.3.$n"] } }
    try {
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $Der)
        $i.subject = $c.Subject; $i.thumbprint = $c.Thumbprint; $i.notAfter = $c.NotAfter
        foreach ($x in $c.Extensions) {
            if ($x.Oid.Value -eq '2.5.29.37') { $i.ekus = @($x.EnhancedKeyUsages | ForEach-Object Value) }
            # Certificate template (V2+: 1.3.6.1.4.1.311.21.7, V1: 1.3.6.1.4.1.311.20.2), as Windows formats it.
            if ($x.Oid.Value -in '1.3.6.1.4.1.311.21.7', '1.3.6.1.4.1.311.20.2') { $fmt = (New-Object Security.Cryptography.AsnEncodedData($x.Oid, $x.RawData)).Format($false); $i.template = if ($fmt -match 'Template=([^(,]+)') { $Matches[1].Trim() } else { $fmt.Trim() } }
        }
        $i.sigAlg = if ($c.SignatureAlgorithm.FriendlyName) { $c.SignatureAlgorithm.FriendlyName } else { $c.SignatureAlgorithm.Value }
        if ($script:AdhMlDsaOids[$c.SignatureAlgorithm.Value]) { $i.sigAlg = $script:AdhMlDsaOids[$c.SignatureAlgorithm.Value]; $i.sigHash = 'ML-DSA' }
        elseif ($i.sigAlg -match '^(sha\d+|md\d)') { $i.sigHash = $Matches[1].ToUpperInvariant() }
        switch ($c.PublicKey.Oid.Value) {
            '1.2.840.113549.1.1.1' {
                $i.keyAlg = 'RSA'
                try { $i.keyBits = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c).KeySize } catch { try { $i.keyBits = $c.PublicKey.Key.KeySize } catch { } }
            }
            '1.2.840.10045.2.1' {
                $i.keyAlg = 'ECC'
                $p = [BitConverter]::ToString($c.PublicKey.EncodedParameters.RawData).Replace('-', '')
                $i.curve = @{ '06082A8648CE3D030107' = 'P-256'; '06052B81040022' = 'P-384'; '06052B81040023' = 'P-521' }[$p]
                $i.keyBits = @{ 'P-256' = 256; 'P-384' = 384; 'P-521' = 521 }[$i.curve]
            }
            default { if ($script:AdhMlDsaOids[$c.PublicKey.Oid.Value]) { $i.keyAlg = 'ML-DSA'; $i.curve = $script:AdhMlDsaOids[$c.PublicKey.Oid.Value] } }
        }
    } catch { $i.issues += "certificate could not be parsed on this machine ($($_.Exception.Message))" }
    if ($i.keyAlg -eq 'RSA' -and $i.keyBits -and $i.keyBits -lt $script:AdhRsaMin) { $i.issues += "RSA $($i.keyBits) key (below $($script:AdhRsaMin))" }
    if ($i.keyAlg -eq 'ECC' -and $i.keyBits -and $i.keyBits -lt 384) { $i.issues += "ECC $($i.curve) key (below P-384)" }
    if ($i.sigHash -in $script:AdhWeakHashes) { $i.issues += "signed with $($i.sigHash)" }
    if ($i.notAfter -and $i.notAfter -lt (Get-Date)) { $i.issues += "expired $($i.notAfter.ToString('yyyy-MM-dd'))" }
    [pscustomobject]$i
}
function Get-AdhCertList { param($Value) if ($null -eq $Value) { @() } elseif ($Value -is [byte[]]) { , $Value } else { @($Value) } }
function Format-AdhKey { param($c) if ($c.keyAlg -eq 'RSA') { "RSA $($c.keyBits)" } elseif ($c.curve) { "$($c.curve)" } else { $c.keyAlg } }

# msPKI-RA-Application-Policies, syntax option 2 (schema 3, or 4 without CT_FLAG_USE_LEGACY_PROVIDER): "Name`Type`Value`..." (MS-CRTD 2.23.2)
function ConvertFrom-AdhCngPolicy {
    param([string]$Text)
    $h = [ordered]@{}; $p = $Text -split '`'
    for ($k = 0; $k + 2 -lt $p.Count; $k += 3) { if ($p[$k]) { $h[$p[$k]] = if ($p[$k + 1] -eq 'DWORD') { [int64]$p[$k + 2] } else { $p[$k + 2] } } }
    $h
}
function ConvertTo-AdhCngPolicy { param($Map) (@(foreach ($k in $Map.Keys) { $v = $Map[$k]; "$k``$(if ($v -is [int] -or $v -is [int64]) { 'DWORD' } else { 'PZPWSTR' })``$v``" }) -join '') }

# One template -> crypto summary and the reasons it is weak.
function Get-AdhTemplateCrypto {
    param($t)
    $schema = [int]"$($t.'msPKI-Template-Schema-Version')"; $pkf = [int64]"$($t.'msPKI-Private-Key-Flag')"
    $cng = $schema -eq 3 -or ($schema -ge 4 -and -not ($pkf -band 0x100))
    $raw = @($t.'msPKI-RA-Application-Policies') -join ''
    $pol = if ($cng -and $raw -match '`') { ConvertFrom-AdhCngPolicy $raw } else { [ordered]@{} }
    $alg = if ($pol['msPKI-Asymmetric-Algorithm']) { [string]$pol['msPKI-Asymmetric-Algorithm'] } elseif ($cng) { 'RSA' } else { 'RSA (CSP)' }
    $hash = if ($pol['msPKI-Hash-Algorithm']) { [string]$pol['msPKI-Hash-Algorithm'] } else { $null }
    $min = [int]"$($t.'msPKI-Minimal-Key-Size')"
    $o = [ordered]@{ name = $t.name; dn = $t.distinguishedName; displayName = $t.displayName; schema = $schema; cng = $cng; algorithm = $alg; hash = $hash; minKey = $min
        pqc = $alg -like 'ML-DSA*'; eku = @($t.pKIExtendedKeyUsage | Where-Object { $_ }); publishedOn = @(); issues = @() }
    if ($o.pqc) { return [pscustomobject]$o }
    if (-not $cng) { $o.issues += "legacy CSP (schema v$schema; CNG needs a v3/v4 template)" }
    if ($alg -match '^RSA' -and $min -lt $script:AdhRsaMin) { $o.issues += "RSA minimum key $min (below $($script:AdhRsaMin))" }
    if ($alg -match 'P256$') { $o.issues += "$alg (below P-384)" }
    if ($hash -in $script:AdhWeakHashes) { $o.issues += "hash $hash" }
    [pscustomobject]$o
}

function Get-AdhPkiFacts {
    param([string]$ConfigNc)
    $pks = "CN=Public Key Services,CN=Services,$ConfigNc"
    $f = [ordered]@{ cas = @(); roots = @(); ntauth = @(); templates = @(); pqcCas = @(); oidBase = $null; compat = $null; pqcAlgorithm = $null; pqcMinKey = $null; pqcCompat = $null }
    foreach ($e in Find-AdhLdap -Base "CN=Enrollment Services,$pks" -Scope OneLevel -Filter '(objectClass=pKIEnrollmentService)' -Props dNSHostName, certificateTemplates, cACertificate) {
        $cert = @(Get-AdhCertList $e.cACertificate | ForEach-Object { Get-AdhCertInfo $_ }) | Select-Object -First 1
        $ca = [ordered]@{ name = $e.name; dn = $e.distinguishedName; host = $e.dNSHostName; templates = @($e.certificateTemplates | Where-Object { $_ }); cert = $cert; hash = $null; hashError = $null }
        # The CA's own signing hash lives in its registry (CSP\CNGHashAlgorithm); read over remote registry (SMB), never WinRM.
        try {
            $hk = Open-AdhRegistry $e.dNSHostName
            try {
                $k = "SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$($e.name)\CSP"
                $ca.hash = "$(Get-AdhReg $hk $k 'CNGHashAlgorithm')"
                if (-not $ca.hash) { $ca.hash = @{ 32772 = 'SHA1'; 32780 = 'SHA256'; 32781 = 'SHA384'; 32782 = 'SHA512'; 32771 = 'MD5' }[[int]"$(Get-AdhReg $hk $k 'HashAlgorithm')"] }
            } finally { $hk.Close() }
        } catch { $ca.hashError = "$($_.Exception.Message)" }
        $f.cas += [pscustomobject]$ca
    }
    $f.pqcCas = @($f.cas | Where-Object { $_.cert.keyAlg -eq 'ML-DSA' })
    try { foreach ($r in Find-AdhLdap -Base "CN=Certification Authorities,$pks" -Scope OneLevel -Filter '(objectClass=certificationAuthority)' -Props cACertificate) { foreach ($b in Get-AdhCertList $r.cACertificate) { $f.roots += Get-AdhCertInfo $b } } } catch { }
    $nt = try { Find-AdhLdap -Base "CN=NTAuthCertificates,$pks" -Scope Base -Props cACertificate | Select-Object -First 1 } catch { $null }
    if ($nt) { foreach ($b in Get-AdhCertList $nt.cACertificate) { $f.ntauth += Get-AdhCertInfo $b } }
    $tprops = 'displayName', 'flags', 'revision', 'msPKI-Template-Schema-Version', 'msPKI-Template-Minor-Revision', 'msPKI-Private-Key-Flag', 'msPKI-Enrollment-Flag', 'msPKI-Certificate-Name-Flag',
    'msPKI-Minimal-Key-Size', 'msPKI-RA-Application-Policies', 'msPKI-RA-Signature', 'pKIDefaultCSPs', 'pKIDefaultKeySpec', 'pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy', 'msPKI-Supersede-Templates', 'msPKI-Cert-Template-OID'
    foreach ($t in Find-AdhLdap -Base "CN=Certificate Templates,$pks" -Scope OneLevel -Filter '(objectClass=pKICertificateTemplate)' -Props $tprops) {
        $x = Get-AdhTemplateCrypto $t
        $x.publishedOn = @($f.cas | Where-Object { $_.templates -contains $t.name } | ForEach-Object name)
        $x | Add-Member -NotePropertyName raw -NotePropertyValue $t
        $f.templates += $x
    }
    # Compatibility bits (0x000F0000 CA level, 0x0F000000 client level; MS-CRTD 2.27) borrowed from the newest CNG template in the forest.
    # Windows Server 2008 / Vista is the lowest level that offers CNG providers; templates made in the console at that level carry 0x01010000.
    $f.compat = 0x01010000
    $best = @($f.templates | Where-Object { $_.cng -and -not $_.pqc } | Sort-Object { [int64]"$($_.raw.'msPKI-Private-Key-Flag')" -band 0x0F0F0000 } -Descending) | Select-Object -First 1
    if ($best -and ([int64]"$($best.raw.'msPKI-Private-Key-Flag')" -band 0x0F0F0000)) { $f.compat = [int64]"$($best.raw.'msPKI-Private-Key-Flag')" -band 0x0F0F0000 }
    $pq = @($f.templates | Where-Object pqc) | Select-Object -First 1
    $f.pqcAlgorithm = if ($pq) { $pq.algorithm } else { 'ML-DSA:65' }
    $f.pqcMinKey = if ($pq -and $pq.minKey) { $pq.minKey } else { @{ 'ML-DSA:44' = 10496; 'ML-DSA:65' = 15616; 'ML-DSA:87' = 20736 }[$f.pqcAlgorithm] }
    $f.pqcCompat = if ($pq -and ([int64]"$($pq.raw.'msPKI-Private-Key-Flag')" -band 0x0F0F0000)) { [int64]"$($pq.raw.'msPKI-Private-Key-Flag')" -band 0x0F0F0000 } else { $f.compat }
    $oid = try { Find-AdhLdap -Base "CN=OID,$pks" -Scope Base -Props 'msPKI-Cert-Template-OID' | Select-Object -First 1 } catch { $null }
    if ($oid) { $f.oidBase = [string]$oid.'msPKI-Cert-Template-OID' }
    [pscustomobject]$f
}

$script:AdhDcTemplates = 'DomainController', 'DomainControllerAuthentication', 'KerberosAuthentication', 'DirectoryEmailReplication'
# EKUs whose protocols accept ML-DSA certificates today (signature only): server/client TLS, code signing, document signing, time stamping, OCSP.
$script:AdhPqcEkus = '1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.3', '1.3.6.1.4.1.311.10.3.12', '1.3.6.1.5.5.7.3.8', '1.3.6.1.5.5.7.3.9'

# How ad360 would fix one weak template (read-only; the plan turns this into steps):
#   inplace  CNG template: raise the minimum key size / curve / hash on the template itself.
#   replace  legacy template that a strong CNG template already covers (same EKUs and subject rules): that template supersedes it.
#   copy     legacy template with no strong equivalent: a CNG copy (RSA 3072, SHA256, KSP) is made, published where the old one is, and supersedes it.
function Get-AdhTemplateFix {
    param($Pki, $T)
    $fix = [ordered]@{ mode = $null; replacement = $null; note = $null; describe = $null }
    if ($T.name -in $script:AdhCaTemplates) { $fix.mode = 'none'; $fix.note = 'CA certificate template: CA keys are renewed by hand (see adcs-ca-crypto)'; $fix.describe = 'manual'; return [pscustomobject]$fix }
    if ($T.cng) {
        $fix.mode = 'inplace'
        $what = @()
        if ($T.algorithm -match '^RSA' -and $T.minKey -lt $script:AdhRsaMin) { $what += "minimum key $($T.minKey) -> $($script:AdhRsaMin)" }
        if ($T.algorithm -match 'P256$') { $what += "$($T.algorithm) -> $($T.algorithm -replace 'P256$','P384')" }
        if ($T.hash -in $script:AdhWeakHashes) { $what += "hash $($T.hash) -> SHA256" }
        $fix.describe = "edit the template: $($what -join ', ')"
    } else {
        $ekus = (@($T.eku) | Sort-Object) -join ','; $nf = [int64]"$($T.raw.'msPKI-Certificate-Name-Flag')"
        $rep = $null
        if ($T.name -notin $script:AdhDcTemplates) {
            $cands = foreach ($c in $Pki.templates) {
                if (-not $c.cng -or $c.pqc -or $c.issues.Count -or $c.name -in $script:AdhDcTemplates) { continue }
                if (((@($c.eku) | Sort-Object) -join ',') -ne $ekus -or [int64]"$($c.raw.'msPKI-Certificate-Name-Flag')" -ne $nf) { continue }
                if (-not @($c.publishedOn | Where-Object { $T.publishedOn -contains $_ }).Count) { continue }
                $c
            }
            $rep = @($cands | Sort-Object @{ e = { $_.algorithm -ne 'RSA' } }, name) | Select-Object -First 1
        }
        if ($rep) { $fix.mode = 'replace'; $fix.replacement = $rep.name; $fix.describe = "'$($rep.name)' ($($rep.algorithm) $($rep.minKey), CNG) supersedes it" }
        else { $fix.mode = 'copy'; $fix.replacement = "$($T.name)-CNG"; $fix.describe = "new CNG copy '$($T.name)-CNG' (RSA $($script:AdhRsaMin), SHA256, KSP) published on $($T.publishedOn -join ', ') supersedes it" }
        if ($T.name -in $script:AdhDcTemplates) { $fix.note = 'Domain controller certificate: test LDAPS, smart card logon and KDC authentication after the change' }
        elseif ($T.name -eq 'EFSRecovery') { $fix.note = 'EFS recovery agent: enroll the new agent and update the EFS recovery policy before retiring the old one' }
    }
    [pscustomobject]$fix
}

function Get-AdhContext {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [switch]$ProbeMembers, [int]$EventDays = 7)
    if ($PSBoundParameters.ContainsKey('Server') -or $PSBoundParameters.ContainsKey('Credential')) { Set-AdhConnection -Server $Server -Credential $Credential }
    $rd = (Get-AdhLdapEntry -Dn 'RootDSE').Properties
    $defNc = [string]$rd['defaultNamingContext'][0]; $cfgNc = [string]$rd['configurationNamingContext'][0]
    $schemaNc = [string]$rd['schemaNamingContext'][0]; $rootNc = [string]$rd['rootDomainNamingContext'][0]
    $head = Find-AdhLdap -Base $defNc -Scope Base -Props fSMORoleOwner, 'ms-DS-MachineAccountQuota', minPwdLength, pwdProperties, lockoutThreshold
    $pdcServer = ([string]$head.fSMORoleOwner) -replace '^CN=NTDS Settings,', ''
    $pdc = (Find-AdhLdap -Base $pdcServer -Scope Base -Server (Get-AdhLdapServer) -Props dNSHostName -Filter '(objectClass=*)' | Select-Object -First 1).dNSHostName
    $sid = $head.objectSid.Value
    $dns = ConvertTo-AdhDnsName $defNc
    $forest = [pscustomobject]@{ RootDomain = ConvertTo-AdhDnsName $rootNc; Name = ConvertTo-AdhDnsName $rootNc }
    # Domain naming master (needed to enable forest optional features such as Recycle Bin): fSMORoleOwner on CN=Partitions.
    $dnmServer = ([string](Find-AdhLdap -Base "CN=Partitions,$cfgNc" -Scope Base -Props fSMORoleOwner).fSMORoleOwner) -replace '^CN=NTDS Settings,', ''
    $dnm = if ($dnmServer) { (Find-AdhLdap -Base $dnmServer -Scope Base -Server (Get-AdhLdapServer) -Props dNSHostName -Filter '(objectClass=*)' | Select-Object -First 1).dNSHostName }
    $forest | Add-Member -NotePropertyName DomainNamingMaster -NotePropertyValue $(if ($dnm) { [string]$dnm } else { $pdc })
    $rootSid = if ($rootNc -eq $defNc) { $sid } else { try { (Find-AdhLdap -Base $rootNc -Scope Base -Server $forest.RootDomain).objectSid.Value } catch { $null } }
    $dom = [pscustomobject]@{ DistinguishedName = $defNc; DNSRoot = $dns; NetBIOSName = $null; DomainSID = $head.objectSid; PDCEmulator = $pdc; DomainControllersContainer = "OU=Domain Controllers,$defNc" }
    $ctx = [ordered]@{
        version = $script:AdhVersion; collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        domain = $dom; forest = $forest; domainSid = $sid; rootDomainSid = $rootSid
        root = $defNc; configNc = $cfgNc; schemaNc = $schemaNc; forestRootNc = $rootNc; pdc = $pdc; eventDays = $EventDays; errors = @(); notes = @()
        runAs = if ($script:AdhConn.credential) { $script:AdhConn.credential.UserName } else { "$env:USERDOMAIN\$env:USERNAME" }
    }
    $ctx.dcs = @(Find-AdhLdap -Base $defNc -Filter '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))' -Props dNSHostName | Where-Object dNSHostName | Sort-Object HostName)
    $ctx.dcFacts = @($ctx.dcs | ForEach-Object { Get-AdhFacts -ComputerName $_.HostName -IsDc $true -Days $EventDays })
    foreach ($f in $ctx.dcFacts | Where-Object { $_.error }) { $ctx.errors += "Could not read $($f.name): $($f.error)" }
    foreach ($f in $ctx.dcFacts | Where-Object { $_.events.note }) { $ctx.notes += "$($f.name): $($f.events.note)" }

    $ctx.computers = @(Find-AdhLdap -Base $defNc -Filter '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props operatingSystem, dNSHostName, primaryGroupID, 'msDS-AllowedToDelegateTo', lastLogonTimestamp)
    $dcIds = @(516, 521)
    $ctx.memberFacts = @()
    $ctx.unreachable = @()
    if ($ProbeMembers) {
        foreach ($c in $ctx.computers | Where-Object { [int]$_.primaryGroupID -notin $dcIds -and $_.operatingSystem -like 'Windows*' -and $_.dNSHostName }) {
            if (Test-AdhPort -HostName $c.dNSHostName -Port 445) {
                $mf = Get-AdhFacts -ComputerName $c.dNSHostName -IsDc $false -Days $EventDays
                if ($mf.error) { $ctx.unreachable += "$($c.name) ($($mf.error))" } else { $ctx.memberFacts += $mf }
            } else { $ctx.unreachable += "$($c.name) (SMB 445 not reachable)" }
        }
    }

    # Privileged users: transitive members of the built-in admin groups, plus anything AdminSDHolder protects.
    # Transitive membership uses LDAP_MATCHING_RULE_IN_CHAIN, so members from other domains of the forest are not expanded.
    $privSids = [ordered]@{
        "$sid-512" = 'Domain Admins'; "$rootSid-519" = 'Enterprise Admins'; "$rootSid-518" = 'Schema Admins'
        'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-548' = 'Account Operators'; 'S-1-5-32-551' = 'Backup Operators'
        'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-550' = 'Print Operators'
    }
    $via = @{}
    $ctx.privGroups = @()
    $ctxObj = [pscustomobject]$ctx
    foreach ($k in $privSids.Keys) {
        try {
            $g = Find-AdhGroupBySid $ctxObj $k
            $gdn = ConvertTo-AdhLdapValue $g.distinguishedName
            $members = @(Find-AdhLdap -Base $defNc -Filter "(memberOf:1.2.840.113556.1.4.1941:=$gdn)" | Where-Object { $_.objectClass -ne 'group' })
            $direct = @(Find-AdhLdap -Base $defNc -Filter "(&(objectClass=group)(memberOf=$gdn))")
            $ctx.privGroups += [pscustomobject]@{ sid = $k; name = $privSids[$k]; dn = $g.distinguishedName; members = $members.Count; nestedGroups = @($direct | ForEach-Object { $_.name }) }
            foreach ($m in $members | Where-Object { $_.objectClass -eq 'user' }) { if (-not $via[$m.distinguishedName]) { $via[$m.distinguishedName] = @() }; $via[$m.distinguishedName] += $privSids[$k] }
        } catch { if ($k -notlike "$rootSid-*" -or $rootSid -eq $sid) { $ctx.errors += "Could not expand $($privSids[$k]): $($_.Exception.Message)" } }
    }
    foreach ($u in Find-AdhLdap -Base $defNc -Filter "(&$($script:AdhUserFilter)(adminCount=1))") { if (-not $via[$u.distinguishedName]) { $via[$u.distinguishedName] = @('adminCount=1 (was privileged)') } }
    $uprops = 'servicePrincipalName', 'pwdLastSet', 'msDS-SupportedEncryptionTypes', 'lastLogonTimestamp', 'memberOf', 'adminCount', 'description'
    $ctx.privUsers = @(foreach ($dn in $via.Keys) {
            $u = Find-AdhLdap -Base $dn -Scope Base -Props $uprops | Select-Object -First 1
            if ($u) { $u | Add-Member -NotePropertyName PrivilegedVia -NotePropertyValue @($via[$dn] | Select-Object -Unique) -Force -PassThru }
        })
    $pu = Find-AdhGroupBySid $ctxObj "$sid-525"
    $ctx.protectedUsersDn = $pu.distinguishedName
    $ctx.protectedUsers = @(Find-AdhLdap -Base $defNc -Filter "(memberOf=$(ConvertTo-AdhLdapValue $pu.distinguishedName))" | ForEach-Object { $_.distinguishedName })
    # Accounts whose password predates the domain getting AES keys (2008 DFL) have no AES keys until the password is changed.
    $ctx.aesCutoff = (Find-AdhGroupBySid $ctxObj "$sid-521" -Props whenCreated).whenCreated
    $ctx.spnUsers = @(Find-AdhLdap -Base $defNc -Filter "(&$($script:AdhUserFilter)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))" -Props $uprops)
    $ctx.krbtgt = Find-AdhLdap -Base $defNc -Filter "(objectSid=$sid-502)" -Props pwdLastSet, 'msDS-KeyVersionNumber' | Select-Object -First 1
    $pp = [int]"$($head.pwdProperties)"
    $ctx.passwordPolicy = [pscustomobject]@{ MinPasswordLength = [int]"$($head.minPwdLength)"; ComplexityEnabled = [bool]($pp -band 1); ReversibleEncryptionEnabled = [bool]($pp -band 16); LockoutThreshold = [int]"$($head.lockoutThreshold)" }
    $ctx.domainObject = [pscustomobject]@{ 'ms-DS-MachineAccountQuota' = $head.'ms-DS-MachineAccountQuota' }
    $rb = Find-AdhLdap -Base "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$cfgNc" -Scope Base -Props 'msDS-EnabledFeatureBL' | Select-Object -First 1
    $ctx.recycleBin = if ($rb) { [pscustomobject]@{ EnabledScopes = @($rb.'msDS-EnabledFeatureBL' | Where-Object { $_ }) } } else { $null }
    $ctx.lapsSchema = [bool](Find-AdhLdap -Base $schemaNc -Scope OneLevel -Filter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)')
    $ctx.legacyLapsSchema = [bool](Find-AdhLdap -Base $schemaNc -Scope OneLevel -Filter '(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)')
    $ctx.lapsComputers = @(); if ($ctx.lapsSchema) { $ctx.lapsComputers = @(Find-AdhLdap -Base $defNc -Filter '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(msLAPS-PasswordExpirationTime=*))' -Props primaryGroupID) }
    $ctx.pre2000 = Find-AdhGroupBySid $ctxObj 'S-1-5-32-554' -Props member
    $ctx.gpoConflicts = Get-AdhGpoSecurityTemplateValues -Domain $dns -Pdc $pdc -Root $defNc
    $ctx.pki = try { Get-AdhPkiFacts -ConfigNc $cfgNc } catch { $ctx.errors += "Could not read AD CS: $($_.Exception.Message)"; $null }
    [pscustomobject]$ctx
}

# Security-template (GptTmpl.inf) registry values in SYSVOL (read over SMB from the PDC).
# A value set there overrides a plain registry policy for the same key.
function Get-AdhGpoSecurityTemplateValues {
    param([string]$Domain, [string]$Pdc, [string]$Root)
    $out = @()
    $srvName = if ($Pdc) { $Pdc } else { $Domain }
    Connect-AdhSmb $srvName
    $names = @{}
    try { foreach ($g in Find-AdhLdap -Base "CN=Policies,CN=System,$Root" -Scope OneLevel -Filter '(objectClass=groupPolicyContainer)' -Props displayName) { $names[$g.name.ToUpperInvariant()] = $g.displayName } } catch { }
    $root = "\\$srvName\SYSVOL\$Domain\Policies"
    foreach ($inf in Get-ChildItem -Path $root -Filter GptTmpl.inf -Recurse -ErrorAction SilentlyContinue) {
        $guid = ($inf.FullName -replace '.*\\Policies\\(\{[^}]+\}).*', '$1')
        $name = if ($names[$guid.ToUpperInvariant()]) { $names[$guid.ToUpperInvariant()] } else { $guid }
        foreach ($line in Get-Content -LiteralPath $inf.FullName -ErrorAction SilentlyContinue) {
            if ($line -match '^\s*MACHINE\\(.+?)\\([^\\=]+?)\s*=\s*\d+\s*,\s*(.*)$') { $out += [pscustomobject]@{ gpo = $name; guid = $guid; key = "HKLM\$($Matches[1])"; valueName = $Matches[2].Trim(); value = $Matches[3].Trim() } }
        }
    }
    , $out
}

function New-AdhResult {
    param(
        [ValidateSet('pass', 'fail', 'warn', 'info', 'unknown')][string]$Status,
        [string]$Current, [string]$Target,
        [string[]]$Evidence = @(),
        [ValidateSet('ready', 'check', 'blocked', 'na')][string]$Readiness = 'na', [string]$ReadinessWhy,
        [object[]]$Objects = @(), [object[]]$Machines = @()
    )
    [ordered]@{ status = $Status; current = $Current; target = $Target; evidence = @($Evidence | Where-Object { $_ }); readiness = $Readiness; readinessWhy = $ReadinessWhy; objects = @($Objects); machines = @($Machines) }
}

# Facts for every machine we could read (DCs first).
function Get-AdhAllFacts { param($Ctx, [switch]$DcOnly) @($Ctx.dcFacts | Where-Object { -not $_.error }) + $(if ($DcOnly) { @() } else { @($Ctx.memberFacts) }) }
function Format-AdhVal { param($v, [string]$unset = 'not set') if ($null -eq $v -or "$v" -eq '') { $unset } else { "$v" } }
function New-AdhObj { param($o, [string]$Detail, [string]$Note) [ordered]@{ name = $o.SamAccountName; dn = $o.DistinguishedName; detail = $Detail; note = $Note } }
function Get-AdhConflict { param($Ctx, [string]$Key, [string]$ValueName) @($Ctx.gpoConflicts | Where-Object { $_.key -eq $Key -and $_.valueName -eq $ValueName } | ForEach-Object { "GPO '$($_.gpo)' sets $ValueName=$($_.value) in its security template; that wins over a registry policy." }) }

$script:AdhChecks = @(
    # ---------------- Network / protocol ("Control") ----------------
    [ordered]@{ id = 'llmnr'; category = 'Network protocols'; title = 'LLMNR is turned off'; sources = 'Alessi #1, AD Security 101'
        why = 'LLMNR answers broadcast name lookups. Tools like Responder answer them first and capture NTLM hashes.'
        test = { param($ctx)
            $m = @(Get-AdhAllFacts $ctx | ForEach-Object { [ordered]@{ name = $_.name; value = Format-AdhVal $_.reg.EnableMulticast 'not set (LLMNR on)'; ok = ($_.reg.EnableMulticast -eq 0) } })
            $bad = @($m | Where-Object { -not $_.ok })
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) machines have LLMNR off" -Target 'Policy EnableMulticast = 0 on every machine' -Machines $m -Readiness 'check' -ReadinessWhy 'Make sure every name your devices use (printers, NAS, scanners) is in DNS. Anything that only worked through LLMNR stops resolving.' -Evidence $(if ($ctx.unreachable.Count) { "Not checked: $($ctx.unreachable -join '; ')" })
        }
    }
    [ordered]@{ id = 'netbios'; category = 'Network protocols'; title = 'NetBIOS name broadcasts (NBT-NS) are turned off'; sources = 'Alessi #1, AD Security 101'
        why = 'NBT-NS is the older broadcast lookup that Responder also poisons.'
        test = { param($ctx)
            $m = @(Get-AdhAllFacts $ctx | ForEach-Object {
                    $adapters = @($_.netbiosAdapters); $allOff = $adapters.Count -and -not @($adapters | Where-Object { $_.option -ne 2 }).Count
                    $ok = ($_.reg.EnableNetbios -eq 0) -or $allOff
                    [ordered]@{ name = $_.name; value = "policy EnableNetbios=$(Format-AdhVal $_.reg.EnableNetbios); adapters: $((@($adapters | ForEach-Object { @{0='DHCP default';1='on';2='off'}[[int]$_.option] }) -join ', '))"; ok = $ok } })
            $bad = @($m | Where-Object { -not $_.ok })
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) machines have NetBIOS name resolution off" -Target 'Policy EnableNetbios = 0 (Windows 11 24H2 / Server 2025 and later)' -Machines $m -Readiness 'check' -ReadinessWhy 'Same dependency as LLMNR: old devices that find each other by NetBIOS name. Older Windows versions ignore this policy and need NetBIOS turned off on the adapter (DHCP option 001 or per adapter).'
        }
    }
    [ordered]@{ id = 'smbv1'; category = 'Network protocols'; title = 'SMBv1 is removed'; sources = 'Alessi #2, AD Security 101'
        why = 'SMBv1 has no modern protections and was the path for EternalBlue / WannaCry.'
        test = { param($ctx)
            $m = @(Get-AdhAllFacts $ctx | ForEach-Object { $on = $_.smb1FeatureInstalled -or $_.smb.serverSmb1; [ordered]@{ name = $_.name; value = "feature installed: $($_.smb1FeatureInstalled); server SMB1 enabled: $($_.smb.serverSmb1)"; ok = -not $on } })
            $bad = @($m | Where-Object { -not $_.ok })
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($bad.Count) of $($m.Count) machines still have SMBv1" -Target 'SMB1 feature not installed and SMB1 server protocol off everywhere' -Machines $m -Readiness 'check' -ReadinessWhy 'Old NAS, scanners and copiers that scan to a share are the usual SMBv1 dependencies.'
        }
    }
    [ordered]@{ id = 'smb-signing'; category = 'Network protocols'; title = 'SMB signing is required (server and client)'; sources = 'Alessi #3, AD Security 201'
        why = 'Without required signing, NTLM authentication can be relayed to SMB (ntlmrelayx).'
        test = { param($ctx)
            $m = @(Get-AdhAllFacts $ctx | ForEach-Object { [ordered]@{ name = $_.name; value = "server requires: $($_.smb.serverRequireSigning); client requires: $($_.smb.clientRequireSigning)"; ok = ($_.smb.serverRequireSigning -eq $true -and $_.smb.clientRequireSigning -eq $true) } })
            $bad = @($m | Where-Object { -not $_.ok })
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) machines require SMB signing both ways" -Target 'RequireSecuritySignature = 1 for LanmanServer and LanmanWorkstation' -Machines $m -Readiness 'check' -ReadinessWhy 'NAS and printer/scanner shares must support signing. Expect some throughput cost on busy file servers.'
        }
    }
    [ordered]@{ id = 'ldap-signing'; category = 'Domain controllers'; title = 'DCs require LDAP signing'; sources = 'Alessi #3, Devore part 3, KB4520412'
        why = 'Unsigned LDAP binds can be relayed or tampered with; an attacker can use a relayed bind to change AD.'
        test = { param($ctx)
            $dc = @(Get-AdhAllFacts $ctx -DcOnly)
            $m = @($dc | ForEach-Object { [ordered]@{ name = $_.name; value = "LDAPServerIntegrity=$(Format-AdhVal $_.dc.LDAPServerIntegrity)"; ok = ($_.dc.LDAPServerIntegrity -eq 2) } })
            $bad = @($m | Where-Object { -not $_.ok })
            $unsigned = @($dc | Where-Object { $_.events.ldapUnsignedLatest -and ($_.events.ldapUnsignedLatest.simpleNoTls + $_.events.ldapUnsignedLatest.saslNoSigning) -gt 0 })
            $clients = @($dc | ForEach-Object { $_.events.ldapUnsignedClients } | Where-Object { $_ })
            $diagOff = @($dc | Where-Object { [int]"$($_.dc.LdapInterfaceDiagLevel)" -lt 2 })
            $ev = @($dc | ForEach-Object { if ($_.events.ldapUnsignedLatest) { "$($_.name): last 2887 summary $($_.events.ldapUnsignedLatest.at): $($_.events.ldapUnsignedLatest.simpleNoTls) simple binds without TLS, $($_.events.ldapUnsignedLatest.saslNoSigning) SASL binds without signing" } else { "$($_.name): no event 2887 in $($ctx.eventDays) days (no unsigned binds reported)" } })
            $ev += @($clients | ForEach-Object { "Unsigned client $($_.client): $($_.binds) binds" })
            $ev += Get-AdhConflict $ctx 'HKLM\System\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity'
            if ($diagOff.Count) { $ev += "LDAP interface diagnostic logging is off on $(($diagOff | ForEach-Object name) -join ', '), so event 2889 (which client) is not logged." }
            $ready = if ($unsigned.Count -or $clients.Count) { 'blocked' } elseif ($diagOff.Count) { 'check' } else { 'ready' }
            $why = switch ($ready) { 'blocked' { 'Clients are still binding without signing. Fix them first (list above), or they stop working.' } 'check' { 'No unsigned binds reported by event 2887. To see per-client detail, set NTDS\Diagnostics "16 LDAP Interface Events" = 2 for a few days first.' } default { 'No unsigned binds seen.' } }
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) DCs require signing" -Target 'LDAPServerIntegrity = 2 (Require signing) on every DC' -Machines $m -Evidence $ev -Readiness $ready -ReadinessWhy $why
        }
    }
    [ordered]@{ id = 'ldap-channel-binding'; category = 'Domain controllers'; title = 'DCs enforce LDAP channel binding'; sources = 'Alessi #3, Devore part 5, ADV190023'
        why = 'Channel binding ties an LDAPS bind to its TLS session, which stops NTLM relay to LDAPS.'
        test = { param($ctx)
            $dc = @(Get-AdhAllFacts $ctx -DcOnly)
            $m = @($dc | ForEach-Object { $v = $_.dc.LdapEnforceChannelBinding; [ordered]@{ name = $_.name; value = "LdapEnforceChannelBinding=$(Format-AdhVal $v) ($(@{0='never';1='when supported';2='always'}[[int]"$v"])); LDAPS listening: $($_.dc.ldapsListening)"; ok = ($v -eq 2) } })
            $bad = @($m | Where-Object { -not $_.ok })
            $fails = ($dc | ForEach-Object { [int]$_.events.channelBindingFailures + [int]$_.events.channelBindingWouldFail } | Measure-Object -Sum).Sum
            $ev = @($dc | ForEach-Object { "$($_.name): $($_.events.channelBindingFailures) channel-binding failures (3039) and $($_.events.channelBindingWouldFail) would-fail events (3074/3075) in $($ctx.eventDays) days" })
            if (-not @($dc | Where-Object { $_.dc.ldapsListening }).Count) { $ev += 'No DC is listening on 636, so nothing uses LDAPS today and enforcing has little to break.' }
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) DCs always enforce channel binding" -Target 'LdapEnforceChannelBinding = 2 (Always) on every DC' -Machines $m -Evidence $ev -Readiness $(if ($fails -gt 0) { 'blocked' } else { 'ready' }) -ReadinessWhy $(if ($fails -gt 0) { 'Some LDAPS clients do not send channel binding tokens. Update them first.' } else { 'No failing LDAPS clients logged. Simple binds over TLS are not affected.' })
        }
    }
    [ordered]@{ id = 'ntlmv1'; category = 'Authentication'; title = 'NTLMv1 and LM are refused'; sources = 'Alessi #6 and AD Security 201, Devore part 1'
        why = 'NTLMv1 responses can be cracked back to the NT hash in minutes, which is as good as the password.'
        test = { param($ctx)
            $all = @(Get-AdhAllFacts $ctx)
            $m = @($all | ForEach-Object { $v = $_.reg.LmCompatibilityLevel; [ordered]@{ name = $_.name; value = "LmCompatibilityLevel=$(Format-AdhVal $v 'not set (OS default 3)')"; ok = ([int]"$v" -ge 5 -and $null -ne $v) } })
            $bad = @($m | Where-Object { -not $_.ok })
            $dc = @(Get-AdhAllFacts $ctx -DcOnly)
            $n = ($dc | ForEach-Object { [int]$_.events.ntlmV1Logons } | Measure-Object -Sum).Sum
            $unread = @($dc | Where-Object { -not $_.events.securityReadable })
            $ev = @($(if ($unread.Count) { "Security log not readable on $(($unread | ForEach-Object { $_.name }) -join ', ') (Remote Event Log Management blocked), so NTLMv1 use there is unknown." } else { "$n NTLMv1 logons on DCs in $($ctx.eventDays) days (event 4624, LmPackageName = NTLM V1)" })) + @($dc | ForEach-Object { $_.events.ntlmV1Sources } | Where-Object { $_ } | ForEach-Object { "NTLMv1 from $($_.source): $($_.logons)" })
            $ev += Get-AdhConflict $ctx 'HKLM\System\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) machines refuse LM and NTLMv1" -Target 'LmCompatibilityLevel = 5 (send NTLMv2 only, refuse LM and NTLM) everywhere' -Machines $m -Evidence $ev -Readiness $(if ($n -gt 0) { 'blocked' } elseif ($unread.Count) { 'check' } else { 'ready' }) -ReadinessWhy $(if ($n -gt 0) { 'Something still authenticates with NTLMv1 (sources above). Fix or retire it first.' } elseif ($unread.Count) { 'Could not read the DC Security log to look for NTLMv1 logons. Check event 4624 (Package Name NTLM V1) on the DC first.' } else { 'No NTLMv1 logons seen on the DCs.' })
        }
    }
    [ordered]@{ id = 'spooler-dc'; category = 'Domain controllers'; title = 'Print Spooler is disabled on DCs'; sources = 'AD Security 101 (Spooler), PrintNightmare / PrinterBug'
        why = 'The spooler on a DC lets any user coerce the DC to authenticate (PrinterBug), which feeds relay and unconstrained-delegation attacks.'
        test = { param($ctx)
            $dc = @(Get-AdhAllFacts $ctx -DcOnly)
            $m = @($dc | ForEach-Object { [ordered]@{ name = $_.name; value = "$($_.spooler.status), $($_.spooler.startType), shared printers: $($_.spooler.sharedPrinters)"; ok = ($_.spooler.startType -eq 'Disabled' -and $_.spooler.status -ne 'Running') } })
            $bad = @($m | Where-Object { -not $_.ok })
            $shared = @($dc | Where-Object { $_.spooler.sharedPrinters -gt 0 })
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) DCs have the spooler disabled" -Target 'Spooler service stopped and Disabled on every DC' -Machines $m -Readiness $(if ($shared.Count) { 'blocked' } else { 'ready' }) -ReadinessWhy $(if ($shared.Count) { 'A DC shares printers. Move them to a print server first.' } else { 'No DC shares a printer. Printer pruning (publishing) stops, which nobody normally uses.' })
        }
    }
    # ---------------- Kerberos / credentials ----------------
    [ordered]@{ id = 'kerberos-aes'; category = 'Authentication'; title = 'Service accounts use AES for Kerberos, not RC4'; sources = 'Alessi #5 and AD Security 101, KB5073381'
        why = 'RC4 service tickets are fast to crack offline (Kerberoasting). Microsoft is removing RC4 as a default through 2026.'
        test = { param($ctx)
            $objs = @(); $blocked = 0
            foreach ($u in $ctx.spnUsers | Where-Object Enabled) {
                $et = $u.'msDS-SupportedEncryptionTypes'
                $rc4 = ($null -eq $et -or $et -eq 0 -or ($et -band 4)) ; $aes = ($et -band 0x18)
                if ($rc4 -or -not $aes) {
                    $old = $u.PasswordLastSet -and $ctx.aesCutoff -and $u.PasswordLastSet -lt $ctx.aesCutoff
                    if ($old) { $blocked++ }
                    $objs += New-AdhObj $u "msDS-SupportedEncryptionTypes=$(Format-AdhVal $et 'not set (KDC default)'), password set $(if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'never' })" $(if ($old) { 'Password older than the domain''s AES keys: reset it before switching to AES only.' })
                }
            }
            $dc = @(Get-AdhAllFacts $ctx -DcOnly)
            $tickets = ($dc | ForEach-Object { [int]$_.events.rc4Tickets } | Measure-Object -Sum).Sum
            $audit = ($dc | ForEach-Object { [int]$_.events.kdcRc4AuditEvents } | Measure-Object -Sum).Sum
            $unread = @($dc | Where-Object { -not $_.events.securityReadable })
            $ev = @($(if ($unread.Count) { "Security log not readable on $(($unread | ForEach-Object { $_.name }) -join ', '), so RC4 ticket use there is unknown." } else { "$tickets Kerberos tickets issued with RC4 on DCs in $($ctx.eventDays) days (4768/4769, type 0x17)" })) + @($dc | ForEach-Object { $_.events.rc4Accounts } | Where-Object { $_ } | ForEach-Object { "RC4 $($_.ticket): $($_.count)" })
            $ev += "$audit KDC RC4 audit events (System log, ids 201-209 from KB5073381)."
            $ev += @($dc | ForEach-Object { "$($_.name): KDC DefaultDomainSupportedEncTypes=$(Format-AdhVal $_.dc.DefaultDomainSupportedEncTypes 'not set (0x18 AES-only after the April 2026 update)'), RC4DefaultDisablementPhase=$(Format-AdhVal $_.dc.RC4DefaultDisablementPhase)" })
            $status = if ($tickets -gt 0 -or @($objs | Where-Object { $_.detail -match '=\d' -and $_.detail -notmatch '=24|=16|=8' }).Count) { 'fail' } elseif ($objs.Count) { 'warn' } else { 'pass' }
            New-AdhResult -Status $status -Current "$($objs.Count) of $(@($ctx.spnUsers).Count) service accounts allow RC4 or have no AES setting; $tickets RC4 tickets seen" -Target 'msDS-SupportedEncryptionTypes = 24 (AES128 + AES256) on every user account with an SPN, and no RC4 tickets issued' -Objects $objs -Evidence $ev -Readiness $(if ($blocked) { 'blocked' } elseif ($tickets -or $unread.Count) { 'check' } else { 'ready' }) -ReadinessWhy $(if ($blocked) { "$blocked account(s) need a password reset first so they get AES keys." } elseif ($tickets) { 'RC4 tickets are still being issued. Check those clients and apps support AES before you switch.' } elseif ($unread.Count) { 'Could not read the DC Security log for RC4 tickets (events 4768/4769, type 0x17). Check it on the DC first.' } else { 'Every listed account has AES keys and no RC4 tickets were seen.' })
        }
    }
    [ordered]@{ id = 'kerberoastable-admins'; category = 'Privileged access'; title = 'No privileged account has an SPN (Kerberoastable admins)'; sources = 'Alessi: Misconfiguration / Credentials'
        why = 'Any user can request a ticket for an SPN and crack it offline. An admin with an SPN is a direct path to Domain Admin.'
        test = { param($ctx)
            $objs = @($ctx.privUsers | Where-Object { $_.Enabled -and $_.servicePrincipalName -and $_.SamAccountName -ne 'krbtgt' } | ForEach-Object { New-AdhObj $_ "SPNs: $(@($_.servicePrincipalName) -join ', ') | via $($_.PrivilegedVia -join ', ')" })
            New-AdhResult -Status $(if ($objs.Count) { 'fail' } else { 'pass' }) -Current "$($objs.Count) privileged account(s) with an SPN" -Target 'No SPN on any privileged account (use a separate, non-admin service account or a gMSA)' -Objects $objs -Readiness $(if ($objs.Count) { 'check' } else { 'na' }) -ReadinessWhy 'Removing an SPN breaks Kerberos to the service it names. Move the service to a gMSA first.'
        }
    }
    [ordered]@{ id = 'asrep-roast'; category = 'Credentials'; title = 'No account skips Kerberos pre-authentication'; sources = 'AD Security 101 (password cleanup)'
        why = '"Do not require Kerberos preauthentication" lets anyone request crackable data for that account without a password (AS-REP roasting).'
        test = { param($ctx)
            $objs = @(Find-AdhLdap -Base $ctx.root -Filter "(&$($script:AdhUserFilter)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" | ForEach-Object { New-AdhObj $_ "enabled: $($_.Enabled)" })
            New-AdhResult -Status $(if ($objs.Count) { 'fail' } else { 'pass' }) -Current "$($objs.Count) account(s) with DONT_REQ_PREAUTH" -Target 'No account has DONT_REQ_PREAUTH' -Objects $objs -Readiness $(if ($objs.Count) { 'ready' } else { 'na' }) -ReadinessWhy 'Only very old Kerberos clients need this flag.'
        }
    }
    [ordered]@{ id = 'passwd-notreqd'; category = 'Credentials'; title = 'No enabled account is allowed an empty password'; sources = 'AD Security 101 (password cleanup)'
        why = 'PASSWD_NOTREQD lets the account have a blank password regardless of the domain policy.'
        test = { param($ctx)
            $objs = @(Find-AdhLdap -Base $ctx.root -Filter "(&$($script:AdhUserFilter)(userAccountControl:1.2.840.113556.1.4.803:=32)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -Props pwdLastSet | ForEach-Object { New-AdhObj $_ "password set $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'never' })" })
            New-AdhResult -Status $(if ($objs.Count) { 'warn' } else { 'pass' }) -Current "$($objs.Count) enabled account(s) with PASSWD_NOTREQD" -Target 'No enabled account has PASSWD_NOTREQD' -Objects $objs -Readiness $(if ($objs.Count) { 'ready' } else { 'na' }) -ReadinessWhy 'Clearing the flag does not change the current password. An account whose password is actually blank will need one set.'
        }
    }
    [ordered]@{ id = 'password-policy'; category = 'Credentials'; title = 'Domain password policy requires 14+ characters'; sources = 'Alessi AD Security 201 (14+ characters, FGPP)'
        why = 'Short passwords fall to spraying and offline cracking.'
        test = { param($ctx)
            $p = $ctx.passwordPolicy
            $ok = $p.MinPasswordLength -ge 14 -and $p.ComplexityEnabled -and -not $p.ReversibleEncryptionEnabled
            New-AdhResult -Status $(if ($ok) { 'pass' } else { 'fail' }) -Current "Minimum length $($p.MinPasswordLength), complexity $($p.ComplexityEnabled), reversible encryption $($p.ReversibleEncryptionEnabled), lockout threshold $($p.LockoutThreshold)" -Target 'Minimum length 14, complexity on, reversible encryption off' -Readiness 'ready' -ReadinessWhy 'Existing passwords keep working. The new length applies at each user''s next change.'
        }
    }
    [ordered]@{ id = 'laps'; category = 'Credentials'; title = 'Windows LAPS manages local admin passwords'; sources = 'Alessi AD Security 101 (LAPS everywhere)'
        why = 'A shared local admin password lets one compromised machine unlock all of them (lateral movement).'
        test = { param($ctx)
            $members = @($ctx.computers | Where-Object { $_.PrimaryGroupID -notin 516, 521 -and $_.OperatingSystem -like 'Windows*' })
            $managed = @(@($ctx.lapsComputers) | Where-Object { $_ } | Where-Object { $_.PrimaryGroupID -notin 516, 521 })
            $m = @(Get-AdhAllFacts $ctx | ForEach-Object { $b = if ($null -ne $_.reg.LapsGpoBackupDirectory) { $_.reg.LapsGpoBackupDirectory } else { $_.reg.LapsCspBackupDirectory }; [ordered]@{ name = $_.name; value = "BackupDirectory=$(Format-AdhVal $b) $(if ($_.isDc) { '(DC: manages the DSRM password)' })"; ok = ($b -eq 2) } })
            $ok = $ctx.lapsSchema -and $members.Count -eq $managed.Count -and -not @($m | Where-Object { -not $_.ok }).Count
            New-AdhResult -Status $(if ($ok) { 'pass' } else { 'fail' }) -Current "Schema extended: $($ctx.lapsSchema); $($managed.Count) of $($members.Count) member computers have a LAPS password in AD" -Target 'Windows LAPS schema, computer self-permission on their OUs, and a policy backing passwords up to AD (BackupDirectory = 2) on every computer' -Machines $m -Evidence @($(if ($ctx.legacyLapsSchema) { 'Legacy Microsoft LAPS schema is present too. Migrate those machines to Windows LAPS.' })) -Readiness 'ready' -ReadinessWhy 'Windows LAPS is built into Windows Server 2019+ and Windows 10/11 with the April 2023 update. The schema extension is permanent.'
        }
    }
    [ordered]@{ id = 'krbtgt'; category = 'Credentials'; title = 'krbtgt password changed in the last 180 days'; sources = 'Microsoft guidance; limits Golden Ticket lifetime'
        why = 'Anyone who ever stole the krbtgt hash can forge tickets (Golden Ticket) until the password is reset twice.'
        test = { param($ctx)
            $age = [int]((Get-Date) - $ctx.krbtgt.PasswordLastSet).TotalDays
            New-AdhResult -Status $(if ($age -gt 365) { 'fail' } elseif ($age -gt 180) { 'warn' } else { 'pass' }) -Current "Last reset $($ctx.krbtgt.PasswordLastSet.ToString('yyyy-MM-dd')) ($age days ago), key version $($ctx.krbtgt.'msDS-KeyVersionNumber')" -Target 'Reset at least every 180 days (one reset at a time, the second one after replication and 10+ hours)' -Readiness 'ready' -ReadinessWhy 'One reset is safe: tickets issued with the previous key keep working. Never reset twice in a row without waiting for full replication and the ticket lifetime.'
        }
    }
    # ---------------- Privileged access ("Access") ----------------
    [ordered]@{ id = 'protected-users'; category = 'Privileged access'; title = 'Admin accounts are in Protected Users'; sources = 'Alessi #7 and AD Security 201'
        why = 'Protected Users members cannot use NTLM, DES or RC4, cannot be delegated, get 4-hour TGTs, and never leave cached credentials.'
        test = { param($ctx)
            $objs = @()
            foreach ($u in $ctx.privUsers | Where-Object Enabled) {
                if ($ctx.protectedUsers -contains $u.DistinguishedName) { continue }
                $note = if ($u.SID.Value -like '*-500') { 'Built-in Administrator: keep out as the break-glass account.' }
                elseif ($u.servicePrincipalName) { 'Has an SPN, so it is a service account; Protected Users would break it.' }
                elseif ($u.PasswordLastSet -and $ctx.aesCutoff -and $u.PasswordLastSet -lt $ctx.aesCutoff) { 'No AES keys yet: reset the password first.' }
                $objs += New-AdhObj $u "via $($u.PrivilegedVia -join ', ')" $note
            }
            $eligible = @($objs | Where-Object { -not $_.note })
            New-AdhResult -Status $(if ($eligible.Count) { 'fail' } elseif ($objs.Count) { 'info' } else { 'pass' }) -Current "$(@($ctx.protectedUsers).Count) member(s); $($eligible.Count) privileged account(s) eligible but not in the group" -Target 'Every interactive admin account in Protected Users, except one documented break-glass account' -Objects $objs -Readiness $(if ($eligible.Count) { 'check' } else { 'na' }) -ReadinessWhy 'Test with one admin first: no NTLM, no delegation, no offline sign-in, and sessions re-authenticate after 4 hours.'
        }
    }
    [ordered]@{ id = 'sensitive-admins'; category = 'Privileged access'; title = 'Admin accounts are marked "sensitive and cannot be delegated"'; sources = 'Alessi AD Security 201 (insecure delegations)'
        why = 'Stops a server with delegation rights from impersonating an admin to other services.'
        test = { param($ctx)
            $objs = @($ctx.privUsers | Where-Object { $_.Enabled -and -not $_.AccountNotDelegated } | ForEach-Object { New-AdhObj $_ "via $($_.PrivilegedVia -join ', ')" $(if ($_.servicePrincipalName) { 'Service account: check it does not need to be delegated.' }) })
            New-AdhResult -Status $(if ($objs.Count) { 'fail' } else { 'pass' }) -Current "$($objs.Count) enabled privileged account(s) can be delegated" -Target 'AccountNotDelegated = true on every privileged account' -Objects $objs -Readiness $(if ($objs.Count) { 'ready' } else { 'na' }) -ReadinessWhy 'Admins rarely need delegation. Only a privileged service account used through delegation would break.'
        }
    }
    [ordered]@{ id = 'unconstrained-delegation'; category = 'Privileged access'; title = 'No non-DC account has unconstrained delegation'; sources = 'Alessi: insecure delegations (ADeleginator)'
        why = 'A server with unconstrained delegation keeps the TGT of everyone who connects, including DCs coerced through the spooler.'
        test = { param($ctx)
            $objs = @(Find-AdhLdap -Base $ctx.root -Filter '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))' | ForEach-Object { [ordered]@{ name = $_.sAMAccountName; dn = $_.DistinguishedName; detail = $_.objectClass; note = $null } })
            New-AdhResult -Status $(if ($objs.Count) { 'fail' } else { 'pass' }) -Current "$($objs.Count) non-DC account(s) trusted for unconstrained delegation" -Target 'Only DCs have TRUSTED_FOR_DELEGATION; anything else uses constrained or resource-based delegation' -Objects $objs -Readiness $(if ($objs.Count) { 'check' } else { 'na' }) -ReadinessWhy 'The app on that server may rely on delegation. Replace it with constrained delegation to the specific services first.'
        }
    }
    [ordered]@{ id = 'machine-account-quota'; category = 'Privileged access'; title = 'Regular users cannot join computers (MachineAccountQuota = 0)'; sources = 'Common hardening baseline (RBCD / noPac abuse)'
        why = 'By default any user can create 10 computer accounts, which several privilege escalation attacks need.'
        test = { param($ctx)
            $q = $ctx.domainObject.'ms-DS-MachineAccountQuota'
            New-AdhResult -Status $(if ($q -eq 0) { 'pass' } else { 'fail' }) -Current "ms-DS-MachineAccountQuota = $(Format-AdhVal $q)" -Target 'ms-DS-MachineAccountQuota = 0' -Readiness 'check' -ReadinessWhy 'Whoever joins machines needs delegated "Create computer objects" on the target OU (or uses pre-staged accounts) before this is set.'
        }
    }
    [ordered]@{ id = 'pre2000-compat'; category = 'Privileged access'; title = 'Pre-Windows 2000 Compatible Access has no anonymous or broad members'; sources = 'Common hardening baseline (anonymous enumeration)'
        why = 'This group grants read access to much of AD. Anonymous Logon or Everyone in it allows unauthenticated enumeration.'
        test = { param($ctx)
            $bad = @{ 'S-1-5-7' = 'Anonymous Logon'; 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users' }
            $objs = @()
            foreach ($dn in $ctx.pre2000.member) { foreach ($k in $bad.Keys) { if ($dn -like "CN=$k,*") { $objs += [ordered]@{ name = $bad[$k]; dn = $dn; detail = $k; note = $(if ($k -eq 'S-1-5-11') { 'Some old apps read AD through this. Lower risk than Anonymous/Everyone.' }) } } } }
            $worst = @($objs | Where-Object { $_.detail -ne 'S-1-5-11' })
            New-AdhResult -Status $(if ($worst.Count) { 'fail' } elseif ($objs.Count) { 'warn' } else { 'pass' }) -Current "Members of concern: $(if ($objs.Count) { ($objs | ForEach-Object name) -join ', ' } else { 'none' })" -Target 'No Anonymous Logon, Everyone or Authenticated Users in Pre-Windows 2000 Compatible Access' -Objects $objs -Readiness $(if ($objs.Count) { 'check' } else { 'na' }) -ReadinessWhy 'Very old apps (NT4-era RAS, some Linux/NAS joins) may read group membership through this. Removing Authenticated Users is the one most likely to matter.'
        }
    }
    [ordered]@{ id = 'privileged-groups'; category = 'Privileged access'; title = 'Privileged groups are small and flat'; sources = 'Alessi: nested security groups, least privilege, tiering'
        why = 'Every extra or nested member of a tier-0 group is another account that can take over the domain.'
        test = { param($ctx)
            $objs = @($ctx.privGroups | ForEach-Object { [ordered]@{ name = $_.name; dn = $_.dn; detail = "$($_.members) effective member(s)$(if ($_.nestedGroups.Count) { "; nested groups: $($_.nestedGroups -join ', ')" })"; note = $null } })
            $issues = @()
            $ea = $ctx.privGroups | Where-Object name -eq 'Enterprise Admins'; $sa = $ctx.privGroups | Where-Object name -eq 'Schema Admins'; $da = $ctx.privGroups | Where-Object name -eq 'Domain Admins'
            if ($sa -and $sa.members) { $issues += 'Schema Admins should be empty except during a schema change.' }
            if ($ea -and $ea.members -gt 1) { $issues += 'Enterprise Admins should be empty (or the built-in Administrator only) day to day.' }
            if ($da -and $da.members -gt 5) { $issues += "Domain Admins has $($da.members) members; keep it to a handful of named tier-0 admins." }
            $nested = @($ctx.privGroups | Where-Object { $_.nestedGroups.Count -and $_.name -ne 'Administrators' })
            if ($nested.Count) { $issues += "Nested groups in: $(($nested | ForEach-Object name) -join ', ')." }
            New-AdhResult -Status $(if ($issues.Count) { 'warn' } else { 'pass' }) -Current $(if ($issues.Count) { $issues -join ' ' } else { 'No issues found.' }) -Target 'Schema Admins and Enterprise Admins empty, Domain Admins only named tier-0 admins, no nesting' -Objects $objs -Evidence @('Manual review: delegated OU permissions and GPO rights (run ADeleginator), and logon scripts (run ScriptSentry).') -Readiness 'na' -ReadinessWhy 'Group membership is a people decision, so ad360 does not change it automatically.'
        }
    }
    [ordered]@{ id = 'recycle-bin'; category = 'Recovery'; title = 'AD Recycle Bin is enabled'; sources = 'Resilience baseline'
        why = 'Lets you restore deleted users, groups and OUs with all attributes and memberships, without an authoritative restore.'
        test = { param($ctx)
            $on = $ctx.recycleBin -and @($ctx.recycleBin.EnabledScopes).Count -gt 0
            New-AdhResult -Status $(if ($on) { 'pass' } else { 'fail' }) -Current $(if ($on) { 'Enabled' } else { 'Not enabled' }) -Target 'Enabled for the forest' -Readiness 'ready' -ReadinessWhy 'Needs forest level 2008 R2 or later. It cannot be turned off again.'
        }
    }
    [ordered]@{ id = 'adcs-esc1'; category = 'Certificate Services'; title = 'No certificate template lets low-privileged users pick the subject (ESC1)'; sources = 'Alessi: misconfigured auth (ADCS), Locksmith'
        why = 'A template where Domain Users enroll, supply their own subject and get a client-auth certificate lets any user become Domain Admin.'
        test = { param($ctx)
            $cfg = $ctx.configNc
            $pub = @{}
            foreach ($ca in Find-AdhLdap -Base "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Filter '(objectClass=pKIEnrollmentService)' -Props certificateTemplates, dNSHostName) { foreach ($t in $ca.certificateTemplates) { $pub[$t] = @($pub[$t]) + $ca.Name } }
            $auth = '1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.4', '2.5.29.37.0'
            $low = @("$($ctx.domainSid)-513", "$($ctx.domainSid)-515", 'S-1-5-11', 'S-1-1-0')
            $enroll = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'; $autoEnroll = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
            $objs = @()
            foreach ($t in Find-AdhLdap -Base "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" -Filter '(objectClass=pKICertificateTemplate)' -Props 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', pKIExtendedKeyUsage, nTSecurityDescriptor -Acl) {
                if (-not $pub[$t.Name]) { continue }
                if (-not ($t.'msPKI-Certificate-Name-Flag' -band 1)) { continue }
                if ($t.'msPKI-Enrollment-Flag' -band 2) { continue }
                if ([int]"$($t.'msPKI-RA-Signature')" -gt 0) { continue }
                $eku = @($t.pKIExtendedKeyUsage)
                if ($eku.Count -and -not @($eku | Where-Object { $_ -in $auth }).Count) { continue }
                $who = @($t.nTSecurityDescriptor.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.ObjectType -in $enroll, $autoEnroll -or "$($_.ActiveDirectoryRights)" -match 'GenericAll') } | ForEach-Object { $_.IdentityReference.Value } | Where-Object { $_ -in $low })
                if ($who.Count) { $objs += [ordered]@{ name = $t.Name; dn = $t.DistinguishedName; detail = "published on $($pub[$t.Name] -join ', '); enroll: $(($who | Select-Object -Unique) -join ', ')"; note = 'Fix in the template: turn off "Supply in the request", or require CA manager approval.' } }
            }
            New-AdhResult -Status $(if ($objs.Count) { 'fail' } else { 'pass' }) -Current "$($objs.Count) published template(s) vulnerable to ESC1" -Target 'No published template with enrollee-supplied subject + authentication EKU + low-privileged enroll rights' -Objects $objs -Evidence @('This covers ESC1 only. Run Locksmith (github.com/TrimarcJake/Locksmith) for ESC2-ESC16.') -Readiness 'na' -ReadinessWhy 'Template security (subject and enroll rights) is changed in the Certificate Templates console; ad360 does not automate it.'
        }
    }
    [ordered]@{ id = 'tls-legacy'; category = 'Network protocols'; title = 'TLS 1.0 and 1.1 are turned off on DCs and member servers'; sources = 'NSA PP-26-4956 (TLS 1.3 with hybrid key exchange), Microsoft TLS 1.0/1.1 deprecation'
        why = 'TLS 1.0 and 1.1 use SHA-1 and old ciphers and can never carry hybrid post-quantum key exchange. NSA wants TLS 1.3 with hybrid key exchange; turning the old versions off is the first step.'
        test = { param($ctx)
            $m = @(Get-AdhAllFacts $ctx | Where-Object { $_.tls -and ($_.isDc -or $_.os -match 'Server') } | ForEach-Object {
                    $f = $_
                    $on = @(foreach ($k in $f.tls.Keys) { if ($f.tls[$k].Enabled -ne 0) { $k } })
                    [ordered]@{ name = $f.name; value = $(if ($on.Count) { "on: $($on -join ', ')$(if (@($f.tls.Values | Where-Object { $null -eq $_.Enabled }).Count) { ' (not set = Windows default, on)' })" } else { 'TLS 1.0 and 1.1 off (server and client)' }); ok = -not $on.Count } })
            $bad = @($m | Where-Object { -not $_.ok })
            New-AdhResult -Status $(if (-not $m.Count) { 'unknown' } elseif ($bad.Count) { 'fail' } else { 'pass' }) -Current "$($m.Count - $bad.Count) of $($m.Count) machines have TLS 1.0 and 1.1 off" `
                -Target 'SCHANNEL TLS 1.0 and TLS 1.1, Server and Client: Enabled = 0, DisabledByDefault = 1 on every machine' -Machines $m `
                -Readiness 'check' -ReadinessWhy 'Find old clients first: SQL Server or .NET apps without TLS 1.2 updates (SchUseStrongCrypto), old Java, printers, scanners and appliances that use LDAPS, SMTP or HTTPS. A reboot is needed before the SCHANNEL change takes effect.'
        }
    }
    [ordered]@{ id = 'adcs-template-crypto'; category = 'Certificate Services'; title = 'Published certificate templates use CNG keys of RSA 3072+ or P-384 and SHA-256 or better'; sources = 'NSA PP-26-4956 (Dec 2026), CNSA 2.0, Microsoft AD CS PQC overview'
        why = 'RSA 2048, P-256, SHA-1 and legacy CSP templates are the first things to retire on the way to post-quantum. CNG (Key Storage Provider) templates are also the only ones that can move to ML-DSA later.'
        test = { param($ctx)
            $pki = $ctx.pki
            if (-not $pki) { return New-AdhResult -Status unknown -Current 'AD CS could not be read' -Target '' }
            if (-not $pki.cas.Count) { return New-AdhResult -Status info -Current 'No enterprise CA in this forest' -Target 'n/a' }
            $weak = @($pki.templates | Where-Object { $_.publishedOn.Count -and $_.issues.Count })
            $objs = foreach ($t in $weak) {
                $fx = Get-AdhTemplateFix $pki $t
                [ordered]@{ name = $t.name; dn = $t.dn; detail = "$($t.issues -join '; ') | on $($t.publishedOn -join ', ') | fix: $($fx.describe)"; note = $fx.note }
            }
            $ok = @($pki.templates | Where-Object { $_.publishedOn.Count -and -not $_.issues.Count } | ForEach-Object { "$($_.name) ($($_.algorithm)$(if ($_.minKey) { " $($_.minKey)" })$(if ($_.hash) { ", $($_.hash)" }))" })
            New-AdhResult -Status $(if ($weak.Count) { 'fail' } else { 'pass' }) -Current "$($weak.Count) of $(@($pki.templates | Where-Object { $_.publishedOn.Count }).Count) published templates are weak" `
                -Target "Every published template: CNG provider, RSA $($script:AdhRsaMin)+ or P-384, SHA-256+ (or ML-DSA)" -Objects @($objs) `
                -Evidence @("Strong: $($ok -join ', ')", 'Existing certificates are not touched; holders move to the stronger template at renewal (or sooner with Reenroll All Certificate Holders in the console).') `
                -Readiness 'check' -ReadinessWhy 'Clients need CNG support (Vista/2008 and later). Apps that open keys only through legacy CryptoAPI (old Java, some VPN/802.1X supplicants, old IIS add-ons) cannot use KSP keys; test those first. Holders need Enroll (and Autoenroll) on the superseding template.'
        }
    }
    [ordered]@{ id = 'adcs-pqc-templates'; category = 'Certificate Services'; title = 'An ML-DSA CA issues ML-DSA templates (separate post-quantum hierarchy)'; sources = 'Microsoft AD CS PQC overview and ML-DSA templates (2026-05), NSA PP-26-4956'
        why = 'NSA and Microsoft want a separate ML-DSA root and issuing CA now, so signing (code, documents, TLS where supported) can move to post-quantum without touching the classical hierarchy.'
        test = { param($ctx)
            $pki = $ctx.pki
            if (-not $pki) { return New-AdhResult -Status unknown -Current 'AD CS could not be read' -Target '' }
            $tgt = 'At least one ML-DSA template published on an ML-DSA CA, and the two hierarchies kept apart'
            if (-not $pki.pqcCas.Count) {
                return New-AdhResult -Status fail -Current 'No enterprise CA with an ML-DSA key' -Target $tgt -Readiness 'blocked' -ReadinessWhy 'Build the ML-DSA root and issuing CA first: Windows Server 2025 with KB5087539, Install-AdcsCertificationAuthority -CryptoProviderName "ML-DSA:65#Microsoft Software Key Storage Provider" -HashAlgorithmName NoHash.'
            }
            $pqNames = @($pki.pqcCas | ForEach-Object name)
            $pqT = @($pki.templates | Where-Object { $_.pqc -and @($_.publishedOn | Where-Object { $_ -in $pqNames }).Count })
            $mixed = @($pki.templates | Where-Object { $_.publishedOn.Count } | ForEach-Object {
                    $t = $_
                    if ($t.pqc -and @($t.publishedOn | Where-Object { $_ -notin $pqNames }).Count) { "$($t.name) (ML-DSA) is published on classical CA $(@($t.publishedOn | Where-Object { $_ -notin $pqNames }) -join ', ')" }
                    if (-not $t.pqc -and @($t.publishedOn | Where-Object { $_ -in $pqNames }).Count) { "$($t.name) (classical) is published on ML-DSA CA $(@($t.publishedOn | Where-Object { $_ -in $pqNames }) -join ', ')" }
                })
            # Classical templates that could get an ML-DSA twin: published, not a CA template, every EKU one that accepts ML-DSA.
            $have = @($pki.templates | ForEach-Object name)
            $cand = @($pki.templates | Where-Object { -not $_.pqc -and $_.publishedOn.Count -and $_.name -notin $script:AdhCaTemplates -and $_.eku.Count -and -not @($_.eku | Where-Object { $_ -notin $script:AdhPqcEkus }).Count -and
                    $have -notcontains "PQC$($_.name)" } |
                ForEach-Object { [ordered]@{ name = $_.name; dn = $_.dn; detail = "EKU $($_.eku -join ', ') | would add PQC$($_.name) ($($pki.pqcAlgorithm)) on $($pqNames -join ', ')"; note = $null } })
            $ev = @("ML-DSA CA(s): $(@($pki.pqcCas | ForEach-Object { "$($_.name) ($($_.cert.curve), expires $(if ($_.cert.notAfter) { $_.cert.notAfter.ToString('yyyy-MM-dd') }))" }) -join '; ')",
                "ML-DSA templates: $(if ($pqT.Count) { ($pqT | ForEach-Object { "$($_.name) ($($_.algorithm))" }) -join ', ' } else { 'none' })",
                'ML-DSA templates run next to the classical ones and never supersede them: Kerberos, smart card logon, IIS TLS bindings, EFS and S/MIME cannot use ML-DSA yet.') + @($mixed)
            $status = if (-not $pqT.Count) { 'fail' } elseif ($mixed.Count) { 'warn' } else { 'pass' }
            New-AdhResult -Status $status -Current "$($pqT.Count) ML-DSA template(s) on $($pqNames.Count) ML-DSA CA(s)$(if ($mixed.Count) { "; $($mixed.Count) hierarchy mix-up(s)" })" -Target $tgt `
                -Objects $(if ($pqT.Count) { @() } else { $cand }) -Evidence $ev -Readiness 'check' -ReadinessWhy 'Enrollment needs Windows 11 24H2/25H2 with KB5067036 or Windows Server 2025 with KB5087539. ML-DSA is signature only: no key exchange or encryption EKUs.'
        }
    }
    [ordered]@{ id = 'adcs-ca-crypto'; category = 'Certificate Services'; title = 'CA certificates use RSA 3072+ / P-384 or ML-DSA, sign with SHA-256+, and are not about to expire'; sources = 'NSA PP-26-4956 (Dec 2026), CNSA 2.0'
        why = 'A root or issuing CA with a weak key or hash undermines every certificate under it, and CA keys take the longest to replace.'
        test = { param($ctx)
            $pki = $ctx.pki
            if (-not $pki) { return New-AdhResult -Status unknown -Current 'AD CS could not be read' -Target '' }
            $soon = (Get-Date).AddDays(365); $objs = @(); $seen = @{}; $ev = @(); $expiring = 0
            foreach ($ca in $pki.cas) {
                $c = $ca.cert
                $ev += "$($ca.name) on $($ca.host): $(Format-AdhKey $c), cert signed $($c.sigAlg), CA signs with $(if ($ca.hash) { $ca.hash } else { "unknown ($($ca.hashError))" }), expires $(if ($c.notAfter) { $c.notAfter.ToString('yyyy-MM-dd') })"
                $iss = @($c.issues)
                if ($ca.hash -in $script:AdhWeakHashes) { $iss += "issues certificates and CRLs signed with $($ca.hash)" }
                if ($c.notAfter -and $c.notAfter -gt (Get-Date) -and $c.notAfter -lt $soon) { $iss += "expires $($c.notAfter.ToString('yyyy-MM-dd'))"; $expiring++ }
                if ($c.thumbprint) { $seen[$c.thumbprint] = $true }
                if ($iss.Count) { $objs += [ordered]@{ name = $ca.name; dn = $ca.dn; detail = $iss -join '; '; note = 'Renewed by hand on the CA (see the steps below).' } }
            }
            foreach ($set in @(@{ n = 'root store'; l = $pki.roots }, @{ n = 'NTAuth'; l = $pki.ntauth })) {
                foreach ($c in $set.l) {
                    if (-not $c.thumbprint -or $seen[$c.thumbprint]) { continue }; $seen[$c.thumbprint] = $true
                    $iss = @($c.issues)
                    if ($c.notAfter -and $c.notAfter -gt (Get-Date) -and $c.notAfter -lt $soon) { $iss += "expires $($c.notAfter.ToString('yyyy-MM-dd'))"; $expiring++ }
                    $ev += "$($set.n): $($c.subject): $(Format-AdhKey $c), $($c.sigAlg), expires $(if ($c.notAfter) { $c.notAfter.ToString('yyyy-MM-dd') })"
                    if ($iss.Count) { $objs += [ordered]@{ name = ($c.subject -replace '^CN=([^,]+).*$', '$1'); dn = "$($set.n) $($c.thumbprint)"; detail = $iss -join '; '; note = $null } }
                }
            }
            $hard = @($objs | Where-Object { $_.detail -notmatch '^expires [0-9-]+$' })
            New-AdhResult -Status $(if ($hard.Count) { 'fail' } elseif ($objs.Count) { 'warn' } else { 'pass' }) -Current "$($objs.Count) CA certificate problem(s) across $($pki.cas.Count) enterprise CA(s) and $(@($pki.roots).Count) root(s)" `
                -Target "RSA $($script:AdhRsaMin)+ or P-384 (or ML-DSA), SHA-256+, more than a year left" -Objects $objs -Evidence $ev -Readiness 'na' -ReadinessWhy 'CA keys and hashes are changed on the CA itself; ad360 shows the steps but does not automate them.'
        }
    }
)

function Get-AdhCheckDefinitions { $script:AdhChecks | ForEach-Object { [pscustomobject]@{ id = $_.id; category = $_.category; title = $_.title; why = $_.why; sources = $_.sources } } }

function Invoke-AdhChecks {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [string[]]$Id)
    foreach ($c in $script:AdhChecks) {
        if ($Id -and $c.id -notin $Id) { continue }
        $r = try { & $c.test $Context } catch { New-AdhResult -Status unknown -Current "Check failed: $($_.Exception.Message)" -Target '' }
        [pscustomobject]([ordered]@{ id = $c.id; category = $c.category; title = $c.title; why = $c.why; sources = $c.sources } + $r)
    }
}
