<#
.SYNOPSIS
  Adds the narrow audit entries (SACLs) that let ad360 see WHO changed Group Policy (event 5136), and nothing else.
  Read-only unless you add -Apply (or -Remove). You run this yourself; ad360 never runs it.
.DESCRIPTION
  Event 5136 is only logged for objects and attributes that carry an audit entry, so turning on
  "Audit Directory Service Changes" by itself logs almost nothing. This script adds audit entries (Everyone,
  Success) only for:
    - groupPolicyContainer objects under CN=Policies: writes to versionNumber, gPCMachineExtensionNames,
      gPCUserExtensionNames, gPCWQLFilter, displayName, flags, gPCFileSysPath, and permission/owner changes
      (delegation and security filtering). Creating and deleting GPOs (5137/5141) on the Policies container.
    - the domain object and every OU: writes to gPLink and gPOptions only (links and Block Inheritance).
    - sites (CN=Sites): writes to gPLink and gPOptions only.
    - WMI filters (msWMI-Som under CN=SOM,CN=WMIPolicy): writes, creates and deletes.
  GPO edits and link changes happen a few times a day, so this adds a handful of events a day. SYSVOL file
  auditing (event 4663) is NOT turned on: that is the part that floods logs. A GPO's versionNumber changes on
  every settings edit, so 5136 on versionNumber already says who edited the settings.

  The audit subcategory itself: -EnableSubcategory creates (or updates) a GPO "ad360 Audit - Directory Service
  Changes" linked to the Domain Controllers OU that sets Advanced Audit Policy > DS Access > Audit Directory
  Service Changes = Success. Without the switch, the script only reports whether a GPO already sets it.

  Every change is journaled in data\gpo-cache\sacl-journal-<time>.json; -Remove takes out exactly the entries
  this script adds (the GPO from -EnableSubcategory is left for you to delete in GPMC).
  No WinRM: LDAP (signed + sealed) and, for -EnableSubcategory, the ActiveDirectory module and SYSVOL over SMB.
.EXAMPLE
  .\gpo\Set-GpoAuditSacl.ps1                          # preview: what is missing
.EXAMPLE
  .\gpo\Set-GpoAuditSacl.ps1 -Apply                   # add the audit entries (asks once)
  .\gpo\Set-GpoAuditSacl.ps1 -Apply -EnableSubcategory
.EXAMPLE
  .\gpo\Set-GpoAuditSacl.ps1 -Remove                  # take the audit entries out again
.EXAMPLE
  .\gpo\Set-GpoAuditSacl.ps1 -Server dc01.contoso.example -Credential (Get-Credential CONTOSO\adm-alex)
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([switch]$Apply, [switch]$Remove, [switch]$EnableSubcategory, [string]$Server, [pscredential]$Credential)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'collectors\Common.ps1')
. (Join-Path $PSScriptRoot 'GpoSync.ps1')
if ($Apply -and $Remove) { throw 'Use -Apply or -Remove, not both.' }

$g = Get-GpoConfig (Get-Ad360Config)
if (-not $Server) { $Server = $g.server }
if (-not $Credential) { $Credential = Get-GpoCredential $g }
$ctx = New-GpoContext -Server $Server -Credential $Credential
Write-Host "Domain $($ctx.dnsDomain), DC $($ctx.dc)"

# schemaIDGUIDs, looked up by name (they are the same in every forest, but reading them avoids typos).
function Get-SchemaGuid { param([string]$Name)
    $e = (Invoke-GpoLdapSearch $ctx.conn $ctx.schemaDn -Scope OneLevel -Filter "(lDAPDisplayName=$Name)" -Attrs 'schemaIDGUID')[0]
    if (-not $e -or -not $e['schemaIDGUID'].Count) { throw "Schema has no $Name" }
    ConvertTo-GpoGuid $e['schemaIDGUID'][0]
}
$G = @{}
foreach ($n in 'groupPolicyContainer', 'organizationalUnit', 'site', 'msWMI-Som', 'versionNumber', 'gPCMachineExtensionNames', 'gPCUserExtensionNames', 'gPCWQLFilter', 'displayName', 'flags', 'gPCFileSysPath', 'gPLink', 'gPOptions') { $G[$n] = Get-SchemaGuid $n }

$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$R = [DirectoryServices.ActiveDirectoryRights]
$I = [DirectoryServices.ActiveDirectorySecurityInheritance]
$empty = [guid]::Empty
$policies = "CN=Policies,CN=System,$($ctx.domainDn)"
$wmi = "CN=SOM,CN=WMIPolicy,CN=System,$($ctx.domainDn)"
$sites = "CN=Sites,$($ctx.configDn)"
$plan = @()
function Add-Plan { param([string]$Dn, [string]$What, $Rights, [guid]$ObjectType, $Inheritance, [guid]$InheritedType)
    $script:plan += [pscustomobject]@{ dn = $Dn; what = $What; rule = New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, $Rights, [Security.AccessControl.AuditFlags]::Success, $ObjectType, $Inheritance, $InheritedType) }
}
foreach ($a in 'versionNumber', 'gPCMachineExtensionNames', 'gPCUserExtensionNames', 'gPCWQLFilter', 'displayName', 'flags', 'gPCFileSysPath') {
    Add-Plan $policies "GPOs: write $a" $R::WriteProperty $G[$a] $I::Descendents $G['groupPolicyContainer']
}
Add-Plan $policies 'GPOs: change permissions or owner (delegation, security filtering)' ($R::WriteDacl -bor $R::WriteOwner) $empty $I::Descendents $G['groupPolicyContainer']
Add-Plan $policies 'GPOs: create and delete' ($R::CreateChild -bor $R::DeleteChild) $G['groupPolicyContainer'] $I::None $empty
foreach ($a in 'gPLink', 'gPOptions') {
    Add-Plan $ctx.domainDn "Domain: write $a" $R::WriteProperty $G[$a] $I::None $empty
    Add-Plan $ctx.domainDn "OUs: write $a" $R::WriteProperty $G[$a] $I::Descendents $G['organizationalUnit']
    Add-Plan $sites "Sites: write $a" $R::WriteProperty $G[$a] $I::Descendents $G['site']
}
Add-Plan $wmi 'WMI filters: write' $R::WriteProperty $empty $I::Descendents $G['msWMI-Som']
Add-Plan $wmi 'WMI filters: create and delete' ($R::CreateChild -bor $R::DeleteChild) $G['msWMI-Som'] $I::None $empty

function Get-Entry { param([string]$Dn)
    $path = "LDAP://$($ctx.host)/$($Dn.Replace('/', '\/'))"
    $auth = [DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing'
    $e = if ($Credential) { New-Object DirectoryServices.DirectoryEntry($path, $Credential.UserName, $Credential.GetNetworkCredential().Password, $auth) } else { $x = New-Object DirectoryServices.DirectoryEntry($path); $x.AuthenticationType = $auth; $x }
    $e.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Sacl
    $e
}
function Test-SameRule { param($a, $b)
    $a.IdentityReference.Value -eq $b.IdentityReference.Value -and $a.ActiveDirectoryRights -eq $b.ActiveDirectoryRights -and $a.AuditFlags -eq $b.AuditFlags -and
    $a.ObjectType -eq $b.ObjectType -and $a.InheritedObjectType -eq $b.InheritedObjectType -and $a.InheritanceType -eq $b.InheritanceType
}

$entries = @{}
$rows = foreach ($p in $plan) {
    if (-not $entries[$p.dn]) { $entries[$p.dn] = Get-Entry $p.dn }
    $existing = @($entries[$p.dn].ObjectSecurity.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]))
    $has = @($existing | Where-Object { Test-SameRule $_ $p.rule }).Count -gt 0
    [pscustomobject]@{ Object = $p.dn; Audit = $p.what; Present = $has; plan = $p }
}
$rows | Format-Table Object, Audit, Present -AutoSize | Out-String -Width 220 | Write-Host

# OUs whose SACL inheritance is turned off won't get the OU entries.
$protected = @()
foreach ($ou in (Invoke-GpoLdapSearch $ctx.conn $ctx.domainDn -Filter '(objectClass=organizationalUnit)' -Attrs 'name')) {
    try { $e = Get-Entry $ou.dn; if ($e.ObjectSecurity.AreAuditRulesProtected) { $protected += $ou.dn } } catch { }
}
if ($protected.Count) { Write-Warning "These OUs block inherited audit entries, so their gPLink changes won't be audited: $($protected -join '; ')" }

# Does any GPO linked to Domain Controllers already set "Audit Directory Service Changes"?
$dcOu = "OU=Domain Controllers,$($ctx.domainDn)"
$cache = Read-GpoCache $g
$subState = 'unknown (run a GPO sync first)'
if ($cache) {
    $h = @{}; foreach ($k in $cache.gpos.Keys) { $h[$k] = $cache.gpos[$k] }; $cache.gpos = $h
    $w = @{}; foreach ($k in $cache.wmiFilters.Keys) { $w[$k] = $cache.wmiFilters[$k] }; $cache.wmiFilters = $w
    $res = Resolve-GpoPrecedence -State $cache -TargetDn $dcOu -Scope computer
    $s = $res.settings | Where-Object { $_.source -eq 'auditpol' -and $_.name -eq 'Audit Directory Service Changes' } | Select-Object -First 1
    $legacy = $res.settings | Where-Object { $_.source -eq 'secedit' -and $_.path -eq 'Event Audit' -and $_.name -eq 'AuditDSAccess' } | Select-Object -First 1
    $subState = if ($s) { "$($s.value) (from GPO '$($s.winner.name)')" } elseif ($legacy -and "$($legacy.value)" -in '1', '3') { "Success through the legacy 'Audit directory service access' category (GPO '$($legacy.winner.name)')" } else { 'not set by any GPO linked to Domain Controllers' }
}
Write-Host "Audit Directory Service Changes on DCs: $subState"
$subOk = $subState -match '^Success'

$missing = @($rows | Where-Object { -not $_.Present })
$present = @($rows | Where-Object { $_.Present })
if (-not $Apply -and -not $Remove) {
    Write-Host "$($missing.Count) audit entr$(if ($missing.Count -eq 1) { 'y' } else { 'ies' }) missing. Run with -Apply to add them$(if (-not $subOk) { ', and -EnableSubcategory to turn on the audit subcategory on DCs' })."
    return
}

$journalDir = Join-Path (Get-Ad360DataDir) 'gpo-cache'
if (-not (Test-Path -LiteralPath $journalDir)) { New-Item -ItemType Directory -Path $journalDir -Force | Out-Null }
$journal = [ordered]@{ at = (Get-Date).ToUniversalTime().ToString('o'); by = [Security.Principal.WindowsIdentity]::GetCurrent().Name; action = if ($Apply) { 'apply' } else { 'remove' }; dc = $ctx.dc; entries = @(); gpo = $null }

if ($Apply -and $missing.Count -and $PSCmdlet.ShouldProcess("$($missing.Count) audit entries on $($ctx.dnsDomain)", 'Add')) {
    foreach ($m in $missing) {
        $e = $entries[$m.Object]
        $e.ObjectSecurity.AddAuditRule($m.plan.rule)
        $journal.entries += [ordered]@{ dn = $m.Object; audit = $m.Audit }
    }
    foreach ($dn in @($missing | ForEach-Object Object | Select-Object -Unique)) { $entries[$dn].CommitChanges() }
    Write-Host "Added $($missing.Count) audit entries."
}
if ($Remove -and $present.Count -and $PSCmdlet.ShouldProcess("$($present.Count) ad360 audit entries on $($ctx.dnsDomain)", 'Remove')) {
    foreach ($m in $present) {
        $e = $entries[$m.Object]
        [void]$e.ObjectSecurity.RemoveAuditRuleSpecific($m.plan.rule)
        $journal.entries += [ordered]@{ dn = $m.Object; audit = $m.Audit }
    }
    foreach ($dn in @($present | ForEach-Object Object | Select-Object -Unique)) { $entries[$dn].CommitChanges() }
    Write-Host "Removed $($present.Count) audit entries."
}

if ($Apply -and $EnableSubcategory -and -not $subOk -and $PSCmdlet.ShouldProcess("GPO 'ad360 Audit - Directory Service Changes' linked to $dcOu", 'Create')) {
    # Same GPO plumbing the hardening console uses (ActiveDirectory module over ADWS, SYSVOL over SMB on the PDC).
    Import-Module ActiveDirectory -Verbose:$false
    . (Join-Path $root 'hardening\HardeningChecks.ps1')
    . (Join-Path $root 'hardening\HardeningActions.ps1')
    Set-AdhConnection -Server $ctx.host -Credential $Credential
    $fsmo = Get-GpoFirst (Invoke-GpoLdapSearch $ctx.conn $ctx.domainDn -Scope Base -Attrs 'fSMORoleOwner')[0] 'fSMORoleOwner'
    $pdc = Get-GpoFirst (Invoke-GpoLdapSearch $ctx.conn $fsmo.Substring($fsmo.IndexOf(',') + 1) -Scope Base -Attrs 'dNSHostName')[0] 'dNSHostName'
    $hctx = [pscustomobject]@{ pdc = $pdc; root = $ctx.domainDn; domain = [pscustomobject]@{ DNSRoot = $ctx.dnsDomain; DomainControllersContainer = $dcOu } }
    $name = 'ad360 Audit - Directory Service Changes'
    Connect-AdhSmb $pdc
    $existing = Find-AdhGpo $hctx $name
    $paths = if ($existing) { Get-AdhGpoPaths $hctx $existing.Name } else { New-AdhGpo $hctx $name }
    $csv = "$($paths.sysvol)\Machine\Microsoft\Windows NT\Audit\audit.csv"
    New-Item -ItemType Directory -Path (Split-Path $csv) -Force | Out-Null
    $lines = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value', ',System,Audit Directory Service Changes,{0cce923c-69ae-11d9-bed3-505054503030},Success,,1')
    [IO.File]::WriteAllText($csv, ($lines -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding $false))
    Update-AdhGpoVersion $hctx $paths @('[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]')
    [void](Set-AdhGpLink -Context $hctx -Target $dcOu -GpoDn $paths.dn)
    Disconnect-AdhSmb
    $journal.gpo = [ordered]@{ name = $name; guid = $paths.guid; linkedTo = $dcOu }
    Write-Host "GPO '$name' ($($paths.guid)) sets Audit Directory Service Changes = Success and is linked to $dcOu. DCs pick it up within about 5 minutes."
}

if ($journal.entries.Count -or $journal.gpo) {
    $jf = Join-Path $journalDir ("sacl-journal-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))
    [IO.File]::WriteAllText($jf, ($journal | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
    Write-Host "Journal: $jf"
}
try { $ctx.conn.Dispose() } catch { }
