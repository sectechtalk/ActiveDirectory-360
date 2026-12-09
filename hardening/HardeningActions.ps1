<#
  AD hardening remediations for ad360. Dot-source AFTER HardeningChecks.ps1.

  Nothing here runs by itself. Get-AdhPlan only describes changes (read-only). Changes happen only through
  Invoke-AdhStep / Invoke-AdhGpoApply, which Invoke-Ad360Hardening.ps1 calls after a preview and a
  confirmation prompt; each returns the "undo" data that the rollback needs.

  No PowerShell remoting / WinRM and no GroupPolicy module:
    - AD changes: LDAP through the ActiveDirectory module (-Server / -Credential from Set-AdhConnection).
    - GPOs: the groupPolicyContainer is created/edited over LDAP and its SYSVOL files (Registry.pol,
      GptTmpl.inf, GPT.INI) over SMB on the PDC. One GPO per item, named "ad360 Hardening - ...",
      linked as link order 1 so it wins over the Default Domain / Default Domain Controllers policies.
      Security options (LDAP signing, NTLM level, SMB signing, channel binding) go in the security
      template, because the Default Domain Controllers Policy already sets some of them there.
    - Machines: remote registry and service control over SMB (445).
  Before a GPO change the current registry value on every reachable machine in scope is recorded.
  Rollback removes the GPO values (and the GPO, if ad360 created it) and writes those recorded values
  back, because security options stay "tattooed" on machines after a GPO is removed.
#>
Set-StrictMode -Off

$script:AdhSecCse = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'

# ---------------- metadata per check id ----------------
# impact: low | medium | high.  reversible: full | partial | none.  scope for GPOs: all (domain root + DC OU) | dc.
$script:AdhActions = @{
    'llmnr' = @{ impact = 'low'; reversible = 'full'; breaks = 'Devices or apps that find each other only through LLMNR (no DNS record) stop resolving names.'
        gpo = @{ name = 'ad360 Hardening - LLMNR off'; scope = 'all'; policy = @(@{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMulticast'; Type = 'DWord'; Value = 0 }) } }
    'netbios' = @{ impact = 'low'; reversible = 'full'; breaks = 'Same as LLMNR, for names that only resolve through NetBIOS broadcasts. Older Windows ignores this policy.'
        gpo = @{ name = 'ad360 Hardening - NetBIOS name resolution off'; scope = 'all'; policy = @(@{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableNetbios'; Type = 'DWord'; Value = 0 }) } }
    'smbv1' = @{ impact = 'low'; reversible = 'full'; breaks = 'Old NAS, copiers and apps that only speak SMBv1 can no longer connect to Windows file shares.'
        gpo = @{ name = 'ad360 Hardening - SMBv1 server off'; scope = 'all'; policy = @(@{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; ValueName = 'SMB1'; Type = 'DWord'; Value = 0 }) }
        notes = @('Where the SMB1 feature is still installed, also remove it: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (needs a reboot).') }
    'smb-signing' = @{ impact = 'medium'; reversible = 'full'; breaks = 'NAS devices, printers or scanners that cannot sign SMB lose access to shares (and scan-to-folder). Busy file servers lose some throughput.'
        gpo = @{ name = 'ad360 Hardening - SMB signing required'; scope = 'all'; sec = @(
                @{ Path = 'MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature'; Value = 1 }
                @{ Path = 'MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\EnableSecuritySignature'; Value = 1 }
                @{ Path = 'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature'; Value = 1 }
                @{ Path = 'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnableSecuritySignature'; Value = 1 }) } }
    'ldap-signing' = @{ impact = 'high'; reversible = 'full'; breaks = 'Any app, appliance or Linux host that binds to a DC without signing or TLS (simple bind on 389, unsigned SASL) is refused. Typical: printers/scanners with LDAP address books, VPNs, firewalls, old Java apps.'
        gpo = @{ name = 'ad360 Hardening - LDAP signing required'; scope = 'dc'; sec = @(@{ Path = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity'; Value = 2 }) } }
    'ldap-channel-binding' = @{ impact = 'medium'; reversible = 'full'; breaks = 'LDAPS (636) clients that do not send a channel binding token are refused. Plain LDAP on 389 and simple binds over TLS are not affected.'
        gpo = @{ name = 'ad360 Hardening - LDAP channel binding enforced'; scope = 'dc'; sec = @(@{ Path = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding'; Value = 2 }) } }
    'ntlmv1' = @{ impact = 'medium'; reversible = 'full'; breaks = 'Anything still using LM or NTLMv1 (very old Windows, some NAS, MSCHAPv1 VPN/Wi-Fi via NPS) fails to authenticate.'
        gpo = @{ name = 'ad360 Hardening - NTLMv1 and LM refused'; scope = 'all'; sec = @(@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel'; Value = 5 }) } }
    'tls-legacy' = @{ impact = 'medium'; reversible = 'full'; breaks = 'Clients and servers that can only do TLS 1.0 or 1.1 fail to connect: old SQL Server, .NET 3.5/4.0 apps without strong crypto, old Java, printers and appliances using LDAPS, SMTP or HTTPS. Takes effect after each machine reboots.'
        gpo = @{ name = 'ad360 Hardening - TLS 1.0 and 1.1 off'; scope = 'all'; policy = @(
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'; ValueName = 'Enabled'; Type = 'DWord'; Value = 0 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'; ValueName = 'DisabledByDefault'; Type = 'DWord'; Value = 1 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client'; ValueName = 'Enabled'; Type = 'DWord'; Value = 0 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client'; ValueName = 'DisabledByDefault'; Type = 'DWord'; Value = 1 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server'; ValueName = 'Enabled'; Type = 'DWord'; Value = 0 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server'; ValueName = 'DisabledByDefault'; Type = 'DWord'; Value = 1 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client'; ValueName = 'Enabled'; Type = 'DWord'; Value = 0 }
                @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client'; ValueName = 'DisabledByDefault'; Type = 'DWord'; Value = 1 }) }
        notes = @('SCHANNEL reads these values at boot: restart each machine (DCs one at a time) after the GPO has applied.', 'The GPO is linked at the domain root, so workstations get it too. Windows 10 and 11 already use TLS 1.2 and 1.3; old line-of-business apps on them are the thing to test.') }
    'spooler-dc' = @{ impact = 'low'; reversible = 'full'; breaks = 'Printers shared from a DC stop, and printer pruning of published printers stops.' }
    'kerberos-aes' = @{ impact = 'medium'; reversible = 'full'; breaks = 'A client or app (often non-Windows, Java keytabs, old appliances) that can only do RC4 can no longer get a ticket for that service. Keytabs made with RC4 must be regenerated.' }
    'kerberoastable-admins' = @{ impact = 'high'; reversible = 'full'; requireTargets = $true; breaks = 'Kerberos to the service named by the SPN stops working (clients may fall back to NTLM or fail). Move the service to a gMSA first.' }
    'asrep-roast' = @{ impact = 'low'; reversible = 'full'; breaks = 'Only very old Kerberos clients that cannot pre-authenticate.' }
    'passwd-notreqd' = @{ impact = 'low'; reversible = 'full'; breaks = 'Nothing, unless the account really has a blank password; then it needs one at next change.' }
    'password-policy' = @{ impact = 'low'; reversible = 'full'; breaks = 'Nothing immediately. Users need 14+ character passwords at their next change; scripts that set short passwords fail.' }
    'laps' = @{ impact = 'low'; reversible = 'partial'; breaks = 'The local Administrator password on each computer is rotated and stored in AD. Anyone who used the old shared password must read it from AD (Get-LapsADPassword) instead. On DCs, LAPS manages the DSRM password.'
        gpo = @{ name = 'ad360 Hardening - Windows LAPS'; scope = 'all'; policy = @(
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'BackupDirectory'; Type = 'DWord'; Value = 2 }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'PasswordAgeDays'; Type = 'DWord'; Value = 30 }
                @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ValueName = 'ADPasswordEncryptionEnabled'; Type = 'DWord'; Value = 1 }) }
        notes = @('The schema extension is permanent (that is normal and harmless). Rollback removes the policy; the self-permission on OUs stays and is harmless.') }
    'krbtgt' = @{ impact = 'medium'; reversible = 'none'; breaks = 'One reset is safe: tickets signed with the previous key still validate. Do not run it again until replication is complete and at least 10 hours (the TGT lifetime) have passed, or every user and service must re-authenticate.' }
    'protected-users' = @{ impact = 'high'; reversible = 'full'; breaks = 'Those admins can no longer use NTLM, RC4/DES, delegation or cached (offline) logon, and must re-authenticate every 4 hours. RDP needs Kerberos (connect by name, not IP).' }
    'sensitive-admins' = @{ impact = 'low'; reversible = 'full'; breaks = 'Services cannot impersonate these accounts through delegation (which an admin should never need).' }
    'unconstrained-delegation' = @{ impact = 'high'; reversible = 'full'; requireTargets = $true; breaks = 'Apps on that server that relay the user''s identity to another service (double hop) stop working until constrained or resource-based delegation is set up.' }
    'machine-account-quota' = @{ impact = 'medium'; reversible = 'full'; breaks = 'Regular users can no longer join computers to the domain. Admins and accounts delegated "Create computer objects" on an OU still can.' }
    'pre2000-compat' = @{ impact = 'medium'; reversible = 'full'; breaks = 'Very old apps and some NAS/Linux joins that read AD as an anonymous or generic user may lose read access to group memberships.' }
    'recycle-bin' = @{ impact = 'low'; reversible = 'none'; breaks = 'Nothing. Deleted objects are kept (with attributes) for the deleted-object lifetime, using a little more database space. It cannot be turned off.' }
    'privileged-groups' = @{ impact = 'n/a'; reversible = 'n/a'; manual = 'Group membership is a people decision. Review the list and remove members by hand.' }
    'adcs-esc1' = @{ impact = 'n/a'; reversible = 'n/a'; manual = 'Fix the template in the Certificate Templates console (untick "Supply in the request" or require CA manager approval), then run Locksmith.' }
    'adcs-template-crypto' = @{ impact = 'medium'; reversible = 'partial'; breaks = 'At renewal (or Reenroll All Certificate Holders), holders get RSA 3072 keys in the Microsoft Software Key Storage Provider instead of RSA 2048 CSP keys. Apps that only open keys through legacy CryptoAPI (old Java, some VPN, Wi-Fi/802.1X supplicants and IIS add-ons) cannot use them. Holders without Enroll/Autoenroll on the superseding template keep the old certificate.'
        notes = @('Template changes reach the CA within a few minutes (restart Active Directory Certificate Services on the CA to pick them up at once). Certificates already issued are not changed, so rollback restores the templates but not certificates issued in between.', 'The old templates stay published so nothing breaks mid-renewal. Unpublish them from the CA once every holder has moved.') }
    'adcs-pqc-templates' = @{ impact = 'low'; reversible = 'full'; requireTargets = $true; breaks = 'Nothing existing changes. The ML-DSA twin keeps the classical template''s Enroll permissions but not Autoenroll, so nobody gets an ML-DSA certificate until they ask for one (an extra client-auth certificate could be picked by 802.1X or VPN clients that cannot use it). It never supersedes the classical template.'
        notes = @('Name the classical templates to twin with -Targets. Only templates whose every EKU works with ML-DSA (server or client TLS, code signing, document signing, time stamping, OCSP) are offered.') }
    'adcs-ca-crypto' = @{ impact = 'n/a'; reversible = 'n/a'; manual = @(
            'ad360 does not change CA keys: it is done on the CA itself, after a backup, and cannot be undone. Steps, run in an elevated prompt ON the CA (console or RDP, never remote PowerShell):'
            '1. Back up the CA and its key first: certutil -backup C:\CABackup (and copy the folder off the CA).'
            '2. Weak signing hash only (the key is fine): certutil -setreg ca\csp\CNGHashAlgorithm SHA256, then net stop certsvc and net start certsvc. New certificates and CRLs are signed with SHA-256 from then on; the CA certificate itself keeps its old signature until it is renewed.'
            '3. Weak CA key (RSA below 3072 or P-256): set RenewalKeyLength=4096 in C:\Windows\CAPolicy.inf, then certutil -renewCert ReuseKeys:false. A subordinate CA sends the request to its parent; a root re-signs itself. Publish the new certificate to AIA and NTAuth (certutil -dspublish -f <new.cer> NTAuthCA) and keep the old one until everything it issued has expired.'
            '4. Do not renew a classical CA into ML-DSA. Build a separate ML-DSA root and issuing CA instead (Windows Server 2025 + KB5087539): Install-AdcsCertificationAuthority -CryptoProviderName "ML-DSA:87#Microsoft Software Key Storage Provider" -HashAlgorithmName NoHash (use the same parameter set as the existing ML-DSA root).'
            '5. Expiring CA certificate: renew it the same way, at least a year before it expires (an issuing CA cannot issue certificates that outlive it).'
            '6. Re-run ad360 (Refresh now) to confirm the item passes.') }
}

function Get-AdhActionMeta { param([string]$Id) $script:AdhActions[$Id] }

# ---------------- planning (read-only) ----------------
function New-AdhStep { param([string]$Kind, [string]$Target, [string]$Change, [string]$From, [string]$To, [hashtable]$Params = @{}) [ordered]@{ kind = $Kind; target = $Target; change = $Change; from = $From; to = $To; params = $Params } }

function Get-AdhLinkTargets { param($Ctx, [string]$Scope) if ($Scope -eq 'dc') { @($Ctx.domain.DomainControllersContainer) } else { @($Ctx.root, $Ctx.domain.DomainControllersContainer) } }
function Get-AdhScopeMachines { param($Ctx, [string]$Scope) @($Ctx.dcs | ForEach-Object HostName) + $(if ($Scope -eq 'dc') { @() } else { @($Ctx.memberFacts | ForEach-Object { $n = $_.name; ($Ctx.computers | Where-Object Name -eq $n | Select-Object -First 1).DNSHostName } | Where-Object { $_ }) }) }
# "MACHINE\System\X\Name" -> @{ Key = 'HKLM\System\X'; ValueName = 'Name' }
function ConvertFrom-AdhSecPath { param([string]$Path) $i = $Path.LastIndexOf('\'); @{ Key = 'HKLM' + $Path.Substring(7, $i - 7); ValueName = $Path.Substring($i + 1) } }

# "...\LanManServer\Parameters\RequireSecuritySignature" -> "LanManServer\RequireSecuritySignature"
function Get-AdhShortName { param([string]$Path) $p = $Path -split '\\'; $k = if ($p[-2] -eq 'Parameters') { $p[-3] } elseif ($p[-2] -in 'Server', 'Client') { "$($p[-3]) $($p[-2])" } else { $p[-2] }; "$k\$($p[-1])" }

function Get-AdhPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)]$Context, [string[]]$Targets)
    $id = $Result.id; $meta = Get-AdhActionMeta $id; $ctx = $Context
    $plan = [ordered]@{ id = $id; automated = -not $meta.manual; impact = $meta.impact; reversible = $meta.reversible; breaks = $meta.breaks; requireTargets = [bool]$meta.requireTargets; notes = @($meta.notes | Where-Object { $_ }); steps = @(); skipped = @() }
    if ($meta.manual) { $plan.notes += $meta.manual; return [pscustomobject]$plan }
    if ($Result.status -eq 'pass') { $plan.notes += 'Already in place. Nothing to change.'; return [pscustomobject]$plan }
    $pick = {
        param($objs)
        $o = @($objs)
        if ($Targets) { $o = @($o | Where-Object { $_.name -in $Targets -or $_.dn -in $Targets }) }
        elseif ($meta.requireTargets) { $plan.skipped += @($o | ForEach-Object { "$($_.name): not changed unless named with -Targets" }); $o = @() }
        else { $plan.skipped += @($o | Where-Object { $_.note } | ForEach-Object { "$($_.name): $($_.note) (name it with -Targets to include it anyway)" }); $o = @($o | Where-Object { -not $_.note }) }
        , $o
    }
    if ($meta.gpo) {
        $g = $meta.gpo
        $links = Get-AdhLinkTargets $ctx $g.scope
        $machines = Get-AdhScopeMachines $ctx $g.scope
        $diff = @($Result.machines | Where-Object { -not $_.ok }).Count; $from = if (@($Result.machines).Count) { "differs on $diff of $(@($Result.machines).Count) machines" } else { $Result.current }
        foreach ($s in @($g.policy)) { if ($s) { $plan.steps += New-AdhStep 'gpo' "GPO '$($g.name)'" "$(Get-AdhShortName "$($s.Key)\$($s.ValueName)") (policy)" $from "$($s.Value)" @{ gpo = $g.name } } }
        foreach ($s in @($g.sec)) { if ($s) { $plan.steps += New-AdhStep 'gpo' "GPO '$($g.name)'" "$(Get-AdhShortName $s.Path) (security option)" $from "$($s.Value)" @{ gpo = $g.name } } }
        $plan.gpo = @{ name = $g.name; links = $links; machines = $machines; policy = @($g.policy | Where-Object { $_ }); sec = @($g.sec | Where-Object { $_ }) }
        $plan.notes += "The GPO is linked (link order 1) to: $($links -join '; '). Machines pick it up at their next policy refresh (DCs within 5 minutes, members within 90-120 minutes). Run gpupdate /target:computer on a machine to apply it sooner."
        if ($ctx.unreachable.Count) { $plan.notes += "Not reachable, so no previous value is recorded for rollback: $($ctx.unreachable -join '; ')." }
    }
    switch ($id) {
        'spooler-dc' { foreach ($f in $ctx.dcFacts | Where-Object { -not $_.error -and ($_.spooler.startType -ne 'Disabled' -or $_.spooler.status -eq 'Running') }) { $plan.steps += New-AdhStep 'service' $f.name 'Spooler service' "$($f.spooler.status), $($f.spooler.startType)" 'Stopped, Disabled' @{ computer = ($ctx.dcs | Where-Object Name -eq $f.name).HostName; service = 'Spooler' } } }
        'kerberos-aes' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'attr' $o.name 'msDS-SupportedEncryptionTypes' ($o.detail -split ',')[0] '24 (AES128 + AES256)' @{ dn = $o.dn; attr = 'msDS-SupportedEncryptionTypes'; value = 24 } } }
        'kerberoastable-admins' { foreach ($o in (& $pick $Result.objects)) { $spns = @((Get-ADUser -Identity $o.dn -Properties servicePrincipalName).servicePrincipalName); $plan.steps += New-AdhStep 'spn-remove' $o.name 'Remove SPNs' ($spns -join ', ') '(none)' @{ dn = $o.dn; spns = $spns } } }
        'asrep-roast' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'uac-bit' $o.name 'Require Kerberos pre-authentication' 'DONT_REQ_PREAUTH set' 'cleared' @{ dn = $o.dn; bit = 0x400000; set = $false } } }
        'passwd-notreqd' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'uac-bit' $o.name 'Require a password' 'PASSWD_NOTREQD set' 'cleared' @{ dn = $o.dn; bit = 0x20; set = $false } } }
        'unconstrained-delegation' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'uac-bit' $o.name 'Remove unconstrained delegation' 'TRUSTED_FOR_DELEGATION set' 'cleared' @{ dn = $o.dn; bit = 0x80000; set = $false } } }
        'sensitive-admins' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'acct-flag' $o.name 'Account is sensitive and cannot be delegated' 'false' 'true' @{ dn = $o.dn; value = $true } } }
        'protected-users' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'group-add' $o.name 'Add to Protected Users' 'not a member' 'member' @{ group = $ctx.protectedUsersDn; member = $o.dn } } }
        'pre2000-compat' { foreach ($o in (& $pick $Result.objects)) { $plan.steps += New-AdhStep 'group-remove' $o.name 'Remove from Pre-Windows 2000 Compatible Access' 'member' 'not a member' @{ group = $ctx.pre2000.DistinguishedName; member = "<SID=$($o.detail)>" } } }
        'machine-account-quota' { $plan.steps += New-AdhStep 'attr' $ctx.domain.DNSRoot 'ms-DS-MachineAccountQuota' "$($ctx.domainObject.'ms-DS-MachineAccountQuota')" '0' @{ dn = $ctx.root; attr = 'ms-DS-MachineAccountQuota'; value = 0 } }
        'password-policy' { $p = $ctx.passwordPolicy; $plan.steps += New-AdhStep 'pwpolicy' 'Default Domain Policy' 'Password policy' "length $($p.MinPasswordLength), complexity $($p.ComplexityEnabled), reversible $($p.ReversibleEncryptionEnabled)" 'length 14, complexity True, reversible False' @{ MinPasswordLength = [Math]::Max(14, [int]$p.MinPasswordLength); ComplexityEnabled = $true; ReversibleEncryptionEnabled = $false } }
        'recycle-bin' { $plan.steps += New-AdhStep 'recycle-bin' $ctx.forest.Name 'Enable AD Recycle Bin' 'Disabled' 'Enabled (permanent)' @{ forest = $ctx.forest.Name } }
        'krbtgt' { $plan.steps += New-AdhStep 'krbtgt-reset' 'krbtgt' 'Reset krbtgt password once' "set $($ctx.krbtgt.PasswordLastSet.ToString('yyyy-MM-dd'))" 'new random password (KDC generated)' @{ dn = $ctx.krbtgt.DistinguishedName } }
        'adcs-template-crypto' {
            $pki = $ctx.pki
            foreach ($o in (& $pick $Result.objects)) {
                $t = @($pki.templates | Where-Object dn -eq $o.dn)[0]; if (-not $t) { continue }
                $fx = Get-AdhTemplateFix $pki $t
                switch ($fx.mode) {
                    'inplace' {
                        $pol = ConvertFrom-AdhCngPolicy (@($t.raw.'msPKI-RA-Application-Policies') -join '')
                        $set = [ordered]@{}
                        if ($t.algorithm -match '^RSA' -and $t.minKey -lt $script:AdhRsaMin) { $set['msPKI-Minimal-Key-Size'] = $script:AdhRsaMin }
                        if ($t.algorithm -match 'P256$') { $pol['msPKI-Asymmetric-Algorithm'] = $t.algorithm -replace 'P256$', 'P384'; $set['msPKI-Minimal-Key-Size'] = 384 }
                        if ($t.hash -in $script:AdhWeakHashes -or ($t.algorithm -match 'P256$' -and $t.hash -eq 'SHA256')) { $pol['msPKI-Hash-Algorithm'] = if ($t.algorithm -match 'P256$') { 'SHA384' } else { 'SHA256' } }
                        $set['msPKI-RA-Application-Policies'] = ConvertTo-AdhCngPolicy $pol
                        $set['msPKI-Template-Minor-Revision'] = [int]"$($t.raw.'msPKI-Template-Minor-Revision')" + 1
                        $plan.steps += New-AdhStep 'tpl-edit' $t.name 'Strengthen template crypto' "$($t.algorithm) $($t.minKey), $($t.hash)" "$($pol['msPKI-Asymmetric-Algorithm']) $(if ($set['msPKI-Minimal-Key-Size']) { $set['msPKI-Minimal-Key-Size'] } else { $t.minKey }), $($pol['msPKI-Hash-Algorithm'])" @{ dn = $t.dn; replace = $set }
                    }
                    'replace' {
                        $r = @($pki.templates | Where-Object name -eq $fx.replacement)[0]
                        $plan.steps += New-AdhStep 'tpl-supersede' $r.name "Supersede '$($t.name)'" "supersedes: $(if ($r.raw.'msPKI-Supersede-Templates') { @($r.raw.'msPKI-Supersede-Templates') -join ', ' } else { 'nothing' })" "also $($t.name)" @{ dn = $r.dn; name = $t.name }
                    }
                    'copy' {
                        $spec = New-AdhTemplateCopySpec -Pki $pki -T $t -CaNames $t.publishedOn
                        $plan.steps += New-AdhStep 'tpl-new' $t.name "New CNG template '$($spec.cn)', published on $($t.publishedOn -join ', '), supersedes '$($t.name)'" "$($t.algorithm) $($t.minKey), schema v$($t.schema)" "RSA $($script:AdhRsaMin), SHA256, KSP" @{ spec = $spec }
                    }
                    default { $plan.skipped += "$($t.name): $($fx.note)" }
                }
            }
        }
        'adcs-pqc-templates' {
            $pki = $ctx.pki
            $pq = @($pki.pqcCas | ForEach-Object name)
            foreach ($o in (& $pick $Result.objects)) {
                $t = @($pki.templates | Where-Object dn -eq $o.dn)[0]; if (-not $t) { continue }
                $spec = New-AdhTemplateCopySpec -Pki $pki -T $t -CaNames $pq -Pqc
                $plan.steps += New-AdhStep 'tpl-new' $t.name "New ML-DSA template '$($spec.cn)', published on $($pq -join ', ')" 'none' "$($pki.pqcAlgorithm), Enroll only" @{ spec = $spec }
            }
        }
        'laps' {
            $pre = @()
            if (-not $ctx.lapsSchema) { $pre += New-AdhStep 'laps-schema' $ctx.forest.Name 'Extend schema for Windows LAPS' 'not extended' 'extended (permanent)' @{} }
            $ous = @($ctx.computers | ForEach-Object { $_.DistinguishedName -replace '^CN=[^,]+,', '' } | Select-Object -Unique)
            foreach ($ou in $ous) { $pre += New-AdhStep 'laps-selfperm' $ou 'Let computers write their own LAPS password' 'not granted' 'granted (SELF)' @{ ou = $ou } }
            $plan.steps = @($pre) + @($plan.steps)
        }
    }
    if ($Targets -and -not $plan.steps.Count -and $Result.objects.Count) { $plan.notes += "None of the -Targets names matched: $($Targets -join ', ')." }
    [pscustomobject]$plan
}

# ---------------- remote registry (SMB) ----------------
# Items: @{ Key = 'HKLM\...'; ValueName; existed; value }. DWORD values only (all ad360 settings are DWORDs).
function Read-AdhRemoteValues {
    param([string]$ComputerName, [object[]]$Items)
    $hk = Open-AdhRegistry $ComputerName
    try {
        foreach ($i in $Items) {
            $v = Get-AdhReg $hk ($i.Key -replace '^HKLM\\', '') $i.ValueName
            [pscustomobject]@{ Key = $i.Key; ValueName = $i.ValueName; existed = ($null -ne $v); value = $v }
        }
    } finally { $hk.Close() }
}
function Write-AdhRemoteValues {
    param([string]$ComputerName, [object[]]$Items)
    $hk = Open-AdhRegistry $ComputerName
    try {
        foreach ($i in $Items) {
            $sub = $i.Key -replace '^HKLM\\', ''
            if ($i.existed) { $k = $hk.CreateSubKey($sub); $k.SetValue($i.ValueName, [int]$i.value, [Microsoft.Win32.RegistryValueKind]::DWord); $k.Close() }
            else { $k = $hk.OpenSubKey($sub, $true); if ($k) { $k.DeleteValue($i.ValueName, $false); $k.Close() } }
        }
    } finally { $hk.Close() }
}

# ---------------- Group Policy without the GroupPolicy module or WinRM ----------------
# A GPO is a groupPolicyContainer in AD plus a folder in SYSVOL. ad360 edits both directly over LDAP and SMB:
#   Machine\Registry.pol                                   policy settings (Administrative Templates)
#   Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf       security options
# then bumps the machine version in AD and GPT.INI and lists the client-side extensions that must run.
$script:AdhRegCse = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'

function Read-AdhPol {
    param([string]$Path)
    $list = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $Path)) { return , $list }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { throw "$Path is not a Registry.pol file" }
    $i = 8
    while ($i -lt $b.Length) {
        $i += 2                                  # [
        $s = $i; while (-not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }; $key = [Text.Encoding]::Unicode.GetString($b, $s, $i - $s); $i += 4   # \0 ;
        $s = $i; while (-not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }; $name = [Text.Encoding]::Unicode.GetString($b, $s, $i - $s); $i += 4 # \0 ;
        $type = [BitConverter]::ToUInt32($b, $i); $i += 6
        $size = [BitConverter]::ToUInt32($b, $i); $i += 6
        $data = New-Object byte[] $size; [Array]::Copy($b, $i, $data, 0, $size); $i += $size + 2   # data ]
        [void]$list.Add([pscustomobject]@{ Key = $key; ValueName = $name; Type = $type; Data = $data })
    }
    , $list
}
function Write-AdhPol {
    param([string]$Path, $Entries)
    $ms = New-Object IO.MemoryStream
    $w = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    $u = [Text.Encoding]::Unicode
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg')); & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $Entries) {
        & $w $u.GetBytes('['); & $w $u.GetBytes("$($e.Key)`0"); & $w $u.GetBytes(';'); & $w $u.GetBytes("$($e.ValueName)`0"); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Type)); & $w $u.GetBytes(';'); & $w ([BitConverter]::GetBytes([uint32]$e.Data.Length)); & $w $u.GetBytes(';')
        & $w ([byte[]]$e.Data); & $w $u.GetBytes(']')
    }
    $dir = Split-Path $Path; if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

# Set/remove [Registry Values] lines in GptTmpl.inf. Set: @{ Path; Value } or @{ Path; line }. Returns the previous lines.
function Edit-AdhSecTemplate {
    param([string]$Inf, [object[]]$Set, [string[]]$Remove)
    $lines = if (Test-Path -LiteralPath $Inf) { @(Get-Content -LiteralPath $Inf -Encoding Unicode) } else { @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1') }
    $sections = [ordered]@{}; $cur = ''
    foreach ($l in $lines) { if ($l -match '^\s*\[(.+)\]\s*$') { $cur = $Matches[1]; if (-not $sections.Contains($cur)) { $sections[$cur] = New-Object System.Collections.ArrayList } } elseif ($cur -and $l.Trim()) { [void]$sections[$cur].Add($l) } }
    if (-not $sections.Contains('Registry Values')) { $sections['Registry Values'] = New-Object System.Collections.ArrayList }
    $rv = $sections['Registry Values']; $prior = @()
    foreach ($s in @($Set)) {
        if (-not $s) { continue }
        $idx = -1; for ($i = 0; $i -lt $rv.Count; $i++) { if ($rv[$i] -like "$($s.Path)=*") { $idx = $i } }
        $prior += [pscustomobject]@{ Path = $s.Path; existed = ($idx -ge 0); line = if ($idx -ge 0) { $rv[$idx] } else { $null } }
        $line = if ($s.line) { $s.line } else { "$($s.Path)=4,$($s.Value)" }
        if ($idx -ge 0) { $rv[$idx] = $line } else { [void]$rv.Add($line) }
    }
    foreach ($p in @($Remove)) { if ($p) { for ($i = $rv.Count - 1; $i -ge 0; $i--) { if ($rv[$i] -like "$($p)=*") { $rv.RemoveAt($i) } } } }
    $dir = Split-Path $Inf; if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -LiteralPath $Inf -Value @(foreach ($k in $sections.Keys) { "[$k]"; $sections[$k] }) -Encoding Unicode
    , $prior
}

function Get-AdhGpoPaths {
    param($Context, [string]$Guid)
    $dns = $Context.domain.DNSRoot
    $root = "\\$($Context.pdc)\SYSVOL\$dns\Policies\$Guid"
    [pscustomobject]@{ guid = $Guid; dn = "CN=$Guid,CN=Policies,CN=System,$($Context.root)"; sysvol = $root; pol = "$root\Machine\Registry.pol"; inf = "$root\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"; ini = "$root\GPT.INI" }
}
function Find-AdhGpo { param($Context, [string]$Name) Get-ADObject -SearchBase "CN=Policies,CN=System,$($Context.root)" -SearchScope OneLevel -LDAPFilter "(&(objectClass=groupPolicyContainer)(displayName=$Name))" -Properties displayName, versionNumber, gPCMachineExtensionNames -Server $Context.pdc }

# Bump the machine half of the GPO version (AD + GPT.INI) and make sure the needed CSEs are listed.
function Update-AdhGpoVersion {
    param($Context, $Paths, [string[]]$Cses)
    $o = Get-ADObject -Identity $Paths.dn -Properties versionNumber, gPCMachineExtensionNames -Server $Context.pdc
    $ext = "$($o.gPCMachineExtensionNames)"
    $all = @([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object { $_.Value }) + @($Cses | Where-Object { $_ })
    $ext = (@($all | Sort-Object -Unique)) -join ''
    $ver = [int]$o.versionNumber + 1
    $repl = @{ versionNumber = $ver }; if ($ext) { $repl.gPCMachineExtensionNames = $ext }
    Set-ADObject -Identity $Paths.dn -Replace $repl -Server $Context.pdc
    $ini = if (Test-Path -LiteralPath $Paths.ini) { @(Get-Content -LiteralPath $Paths.ini | Where-Object { $_ -notmatch '^\s*Version\s*=' }) } else { @('[General]') }
    if ($ini -notcontains '[General]') { $ini = @('[General]') + $ini }
    $out = foreach ($l in $ini) { $l; if ($l -eq '[General]') { "Version=$ver" } }
    Set-Content -LiteralPath $Paths.ini -Value $out -Encoding Ascii
}

function New-AdhGpo {
    param($Context, [string]$Name)
    $guid = [guid]::NewGuid().ToString('B').ToUpperInvariant()
    $paths = Get-AdhGpoPaths $Context $guid
    $dns = $Context.domain.DNSRoot
    New-ADObject -Name $guid -Type groupPolicyContainer -Path "CN=Policies,CN=System,$($Context.root)" -Server $Context.pdc -OtherAttributes @{
        displayName = $Name; gPCFileSysPath = "\\$dns\SysVol\$dns\Policies\$guid"; gPCFunctionalityVersion = 2; flags = 0; versionNumber = 0
    }
    New-ADObject -Name 'Machine' -Type container -Path $paths.dn -Server $Context.pdc
    New-ADObject -Name 'User' -Type container -Path $paths.dn -Server $Context.pdc
    Connect-AdhSmb $Context.pdc
    New-Item -ItemType Directory -Path "$($paths.sysvol)\Machine", "$($paths.sysvol)\User" -Force | Out-Null
    Set-Content -LiteralPath $paths.ini -Value @('[General]', 'Version=0', "displayName=$Name") -Encoding Ascii
    # Give the folder the same permissions as the Default Domain Policy folder, as GPMC would.
    try { $ref = Get-Acl -LiteralPath "\\$($Context.pdc)\SYSVOL\$dns\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}"; Set-Acl -LiteralPath $paths.sysvol -AclObject $ref } catch { Write-Warning "Could not copy SYSVOL permissions: $($_.Exception.Message)" }
    $paths
}
function Remove-AdhGpo {
    param($Context, [string]$Guid)
    $paths = Get-AdhGpoPaths $Context $Guid
    foreach ($o in Get-ADObject -LDAPFilter "(gPLink=*$Guid*)" -Properties gPLink -Server $Context.pdc) { Set-AdhGpLink -Context $Context -Target $o.DistinguishedName -GpoDn $paths.dn -Remove }
    Connect-AdhSmb $Context.pdc
    if (Test-Path -LiteralPath $paths.sysvol) { Remove-Item -LiteralPath $paths.sysvol -Recurse -Force }
    Remove-ADObject -Identity $paths.dn -Recursive -Confirm:$false -Server $Context.pdc
}
# gPLink lists links as [LDAP://<dn>;<options>]; the LAST entry is link order 1 (highest precedence).
function Set-AdhGpLink {
    param($Context, [string]$Target, [string]$GpoDn, [switch]$Remove)
    $o = Get-ADObject -Identity $Target -Properties gPLink -Server $Context.pdc
    $links = @([regex]::Matches("$($o.gPLink)", '\[LDAP://([^;\]]+);(\d+)\]') | ForEach-Object { [pscustomobject]@{ dn = $_.Groups[1].Value; opt = $_.Groups[2].Value } })
    $mine = @($links | Where-Object { $_.dn -eq $GpoDn })
    if ($Remove) { if (-not $mine.Count) { return $false }; $links = @($links | Where-Object { $_.dn -ne $GpoDn }) }
    else { if ($mine.Count) { return $false }; $links = @($links) + [pscustomobject]@{ dn = $GpoDn; opt = '0' } }
    $val = ($links | ForEach-Object { "[LDAP://$($_.dn);$($_.opt)]" }) -join ''
    if ($val) { Set-ADObject -Identity $Target -Replace @{ gPLink = $val } -Server $Context.pdc } else { Set-ADObject -Identity $Target -Clear gPLink -Server $Context.pdc }
    $true
}

# ---------------- certificate templates (LDAP only; the CA reads templates and its certificateTemplates list from AD) ----------------
$script:AdhAutoEnrollGuid = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
# Attributes copied from the source template when ad360 makes a CNG or ML-DSA copy (the same ones the console's Duplicate copies).
$script:AdhTemplateCopyAttrs = 'flags', 'pKIDefaultKeySpec', 'pKIKeyUsage', 'pKIMaxIssuingDepth', 'pKICriticalExtensions', 'pKIExpirationPeriod', 'pKIOverlapPeriod', 'pKIExtendedKeyUsage',
'msPKI-RA-Signature', 'msPKI-Enrollment-Flag', 'msPKI-Private-Key-Flag', 'msPKI-Certificate-Name-Flag', 'msPKI-Minimal-Key-Size', 'msPKI-Certificate-Application-Policy', 'msPKI-Certificate-Policy',
'msPKI-RA-Policies', 'msPKI-Supersede-Templates', 'pKIDefaultCSPs', 'msPKI-Template-Schema-Version', 'msPKI-RA-Application-Policies'

# Read-only: what a copy of template $T would look like. -Pqc makes the ML-DSA twin; otherwise a CNG RSA 3072 / SHA256 copy that supersedes $T.
function New-AdhTemplateCopySpec {
    param($Pki, $T, [string[]]$CaNames, [switch]$Pqc)
    $raw = $T.raw
    $keySpec = [int]"$($raw.pKIDefaultKeySpec)"; if (-not $keySpec) { $keySpec = 1 }
    $pol = [ordered]@{}
    # A schema v1/v2 template keeps RA application policies as plain OIDs (MS-CRTD 2.23.1); v3 carries them inside the triplet string.
    $raOids = if (-not $T.cng) { @($raw.'msPKI-RA-Application-Policies' | Where-Object { $_ -and $_ -notmatch '`' }) } else { @() }
    if ($raOids.Count) { $pol['msPKI-RA-Application-Policies'] = $raOids -join ',' }
    if ($Pqc) {
        $pol['msPKI-Asymmetric-Algorithm'] = $Pki.pqcAlgorithm; $pol['msPKI-Hash-Algorithm'] = 'NoHash'; $pol['msPKI-Key-Usage'] = [int64]2
    } else {
        $pol['msPKI-Asymmetric-Algorithm'] = 'RSA'; $pol['msPKI-Hash-Algorithm'] = 'SHA256'
        if ($keySpec -eq 2) { $pol['msPKI-Key-Usage'] = [int64]2 } else { $pol['msPKI-Key-Usage'] = [int64]16777215; $pol['msPKI-Symmetric-Algorithm'] = 'AES'; $pol['msPKI-Symmetric-Key-Length'] = [int64]256 }
    }
    $pkf = ([int64]"$($raw.'msPKI-Private-Key-Flag')" -band 0x0000FEFF) -bor $(if ($Pqc) { $Pki.pqcCompat } else { $Pki.compat })
    $ekus = @($T.eku)
    $ov = [ordered]@{
        'msPKI-Template-Schema-Version' = 3
        'msPKI-Private-Key-Flag'        = [int]$pkf
        'pKIDefaultCSPs'                = [string[]]@('1,Microsoft Software Key Storage Provider')
        'msPKI-RA-Application-Policies' = ConvertTo-AdhCngPolicy $pol
        'msPKI-Minimal-Key-Size'        = if ($Pqc) { [int]$Pki.pqcMinKey } else { $script:AdhRsaMin }
        'revision'                      = 100
        'msPKI-Template-Minor-Revision' = 1
    }
    if ($ekus.Count) { $ov['msPKI-Certificate-Application-Policy'] = [string[]]$ekus }
    if ($Pqc) {
        $ov['pKIDefaultKeySpec'] = 2; $ov['pKIKeyUsage'] = [byte[]](0x80, 0x00); $ov['msPKI-Supersede-Templates'] = $null
        $cn = "PQC$($T.name)"; $dn = "$($T.displayName) (ML-DSA)"
    } else {
        $ov['msPKI-Supersede-Templates'] = [string[]]@(@($raw.'msPKI-Supersede-Templates' | Where-Object { $_ }) + $T.name | Select-Object -Unique)
        $cn = "$($T.name)-CNG"; $dn = "$($T.displayName) (CNG)"
    }
    [pscustomobject]@{ cn = $cn; displayName = $dn; sourceDn = $T.dn; overrides = $ov; publishOn = @($Pki.cas | Where-Object { $_.name -in $CaNames } | ForEach-Object dn); oidBase = $Pki.oidBase; stripAutoenroll = [bool]$Pqc }
}

# Values from Get-ADObject -> types New-ADObject / Set-ADObject accept.
function ConvertTo-AdhAdValue {
    param($v)
    if ($null -eq $v) { return $null }
    if ($v -is [byte[]]) { return , $v }
    if ($v -is [Collections.ICollection] -and $v -isnot [string]) { $a = @($v); if (-not $a.Count) { return $null }; if ($a[0] -is [byte[]]) { return , $a[0] }; if ($a.Count -eq 1) { $v = $a[0] } else { return [string[]]@($a | ForEach-Object { "$_" }) } }
    if ($v -is [int64] -and $v -le [int]::MaxValue -and $v -ge [int]::MinValue) { return [int]$v }
    $v
}
# Journals come back from JSON as PSCustomObjects; walk either kind.
function Get-AdhMapEntries { param($m) if ($m -is [Collections.IDictionary]) { foreach ($k in $m.Keys) { [pscustomobject]@{ Name = $k; Value = $m[$k] } } } else { foreach ($p in $m.PSObject.Properties) { [pscustomobject]@{ Name = $p.Name; Value = $p.Value } } } }

function New-AdhTemplateCopy {
    param($Spec, $Context)
    $srv = $Context.pdc; $pks = "CN=Public Key Services,CN=Services,$($Context.configNc)"
    if (-not $Spec.oidBase) { throw 'The forest OID base (CN=OID msPKI-Cert-Template-OID) was not found.' }
    if (Get-ADObject -LDAPFilter "(cn=$(ConvertTo-AdhLdapValue $Spec.cn))" -SearchBase "CN=Certificate Templates,$pks" -SearchScope OneLevel -Server $srv) { throw "A template named $($Spec.cn) already exists." }
    $src = Get-ADObject -Identity $Spec.sourceDn -Properties ($script:AdhTemplateCopyAttrs + 'nTSecurityDescriptor') -Server $srv
    $attrs = @{}
    foreach ($a in $script:AdhTemplateCopyAttrs) { $v = ConvertTo-AdhAdValue $src.$a; if ($null -ne $v) { $attrs[$a] = $v } }
    foreach ($e in Get-AdhMapEntries $Spec.overrides) { $v = ConvertTo-AdhAdValue $e.Value; if ($null -eq $v) { $attrs.Remove($e.Name) } else { $attrs[$e.Name] = $v } }
    $attrs['flags'] = ([int]"$($attrs['flags'])" -band (-bnot 0x10000)) -bor 0x20000      # not a default template any more; modified
    # Template OID: <forest base>.<random>.<random>, registered as an msPKI-Enterprise-Oid object like the console does.
    do {
        $r1 = Get-Random -Minimum 1000000 -Maximum 16777215; $r2 = Get-Random -Minimum 1000000 -Maximum 16777215
        $oid = "$($Spec.oidBase).$r1.$r2"
    } while (Get-ADObject -LDAPFilter "(msPKI-Cert-Template-OID=$oid)" -SearchBase "CN=OID,$pks" -Server $srv)
    $oidCn = "$r2.$([guid]::NewGuid().ToString('N').ToUpperInvariant())"
    $attrs['msPKI-Cert-Template-OID'] = $oid; $attrs['displayName'] = $Spec.displayName
    $undo = [ordered]@{ cn = $Spec.cn; dn = "CN=$($Spec.cn),CN=Certificate Templates,$pks"; oidDn = "CN=$oidCn,CN=OID,$pks"; published = @() }
    try {
        New-ADObject -Name $oidCn -Type 'msPKI-Enterprise-Oid' -Path "CN=OID,$pks" -Server $srv -OtherAttributes @{ 'msPKI-Cert-Template-OID' = $oid; displayName = $Spec.displayName; flags = 1 }
        New-ADObject -Name $Spec.cn -Type pKICertificateTemplate -Path "CN=Certificate Templates,$pks" -Server $srv -OtherAttributes $attrs
        $sd = $src.nTSecurityDescriptor
        if ($Spec.stripAutoenroll) { foreach ($r in @($sd.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.ObjectType -eq $script:AdhAutoEnrollGuid })) { [void]$sd.RemoveAccessRuleSpecific($r) } }
        Set-ADObject -Identity $undo.dn -Replace @{ nTSecurityDescriptor = $sd } -Server $srv
        foreach ($ca in @($Spec.publishOn)) { Set-ADObject -Identity $ca -Add @{ certificateTemplates = $Spec.cn } -Server $srv; $undo.published += $ca }
    } catch {
        $err = $_.Exception.Message
        try { Remove-AdhTemplateCopy -Undo $undo -Context $Context | Out-Null } catch { }
        throw "Creating $($Spec.cn) failed and was cleaned up: $err"
    }
    $undo
}
function Remove-AdhTemplateCopy {
    param($Undo, $Context)
    $srv = $Context.pdc
    foreach ($ca in @($Undo.published)) { try { Set-ADObject -Identity $ca -Remove @{ certificateTemplates = $Undo.cn } -Server $srv } catch { } }
    foreach ($d in $Undo.dn, $Undo.oidDn) { if ($d -and (Get-ADObject -LDAPFilter '(objectClass=*)' -SearchBase $d -SearchScope Base -Server $srv -ErrorAction SilentlyContinue)) { Remove-ADObject -Identity $d -Confirm:$false -Server $srv } }
    "$($Undo.cn): unpublished and deleted."
}

# ---------------- apply / undo (the only code that changes anything) ----------------
function Invoke-AdhGpoApply {
    param($Plan, $Context)
    $g = $Plan.gpo
    $items = @($g.policy | ForEach-Object { @{ Key = $_.Key; ValueName = $_.ValueName } }) + @($g.sec | ForEach-Object { ConvertFrom-AdhSecPath $_.Path })
    $prior = @()
    foreach ($m in $g.machines) {
        try { $prior += [pscustomobject]@{ computer = $m; values = @(Read-AdhRemoteValues -ComputerName $m -Items $items) } }
        catch { $prior += [pscustomobject]@{ computer = $m; error = $_.Exception.Message } }
    }
    Connect-AdhSmb $Context.pdc
    $existing = Find-AdhGpo $Context $g.name
    $created = -not $existing
    $paths = if ($existing) { Get-AdhGpoPaths $Context $existing.Name } else { New-AdhGpo $Context $g.name }
    $undo = [ordered]@{ gpoName = $g.name; guid = $paths.guid; created = $created; linked = @(); priorPolicy = @(); priorSec = @(); machinePrior = $prior }
    $cses = @()
    if (@($g.policy).Count) {
        $pol = Read-AdhPol $paths.pol
        foreach ($s in $g.policy) {
            $k = $s.Key -replace '^HKLM\\', ''
            $hit = @($pol | Where-Object { $_.Key -eq $k -and $_.ValueName -eq $s.ValueName })
            $undo.priorPolicy += [pscustomobject]@{ Key = $k; ValueName = $s.ValueName; existed = [bool]$hit.Count; type = if ($hit.Count) { $hit[0].Type } else { $null }; data = if ($hit.Count) { [Convert]::ToBase64String($hit[0].Data) } else { $null } }
            foreach ($h in $hit) { [void]$pol.Remove($h) }
            [void]$pol.Add([pscustomobject]@{ Key = $k; ValueName = $s.ValueName; Type = 4; Data = [BitConverter]::GetBytes([uint32]$s.Value) })
        }
        Write-AdhPol $paths.pol $pol
        $cses += $script:AdhRegCse
    }
    if (@($g.sec).Count) { $undo.priorSec = @(Edit-AdhSecTemplate -Inf $paths.inf -Set $g.sec); $cses += $script:AdhSecCse }
    Update-AdhGpoVersion $Context $paths $cses
    foreach ($t in $g.links) { if (Set-AdhGpLink -Context $Context -Target $t -GpoDn $paths.dn) { $undo.linked += $t } }
    $undo
}
function Undo-AdhGpo {
    param($Undo, $Context)
    $msgs = @()
    Connect-AdhSmb $Context.pdc
    $paths = Get-AdhGpoPaths $Context $Undo.guid
    if (-not (Get-ADObject -LDAPFilter "(cn=$($Undo.guid))" -SearchBase "CN=Policies,CN=System,$($Context.root)" -Server $Context.pdc)) { $msgs += "GPO '$($Undo.gpoName)' no longer exists; nothing to revert in Group Policy." }
    elseif ($Undo.created) { Remove-AdhGpo $Context $Undo.guid; $msgs += "Removed GPO '$($Undo.gpoName)' and its links." }
    else {
        if (@($Undo.priorPolicy).Count) {
            $pol = Read-AdhPol $paths.pol
            foreach ($p in $Undo.priorPolicy) {
                foreach ($h in @($pol | Where-Object { $_.Key -eq $p.Key -and $_.ValueName -eq $p.ValueName })) { [void]$pol.Remove($h) }
                if ($p.existed) { [void]$pol.Add([pscustomobject]@{ Key = $p.Key; ValueName = $p.ValueName; Type = [uint32]$p.type; Data = [Convert]::FromBase64String($p.data) }) }
            }
            Write-AdhPol $paths.pol $pol
        }
        if (@($Undo.priorSec).Count) {
            [void](Edit-AdhSecTemplate -Inf $paths.inf -Set @($Undo.priorSec | Where-Object { $_.existed } | ForEach-Object { @{ Path = $_.Path; line = $_.line } }) -Remove @($Undo.priorSec | Where-Object { -not $_.existed } | ForEach-Object { $_.Path }))
        }
        Update-AdhGpoVersion $Context $paths @()
        foreach ($t in @($Undo.linked)) { [void](Set-AdhGpLink -Context $Context -Target $t -GpoDn $paths.dn -Remove) }
        $msgs += "Restored the previous values in existing GPO '$($Undo.gpoName)'."
    }
    foreach ($m in @($Undo.machinePrior)) {
        if ($m.error) { $msgs += "$($m.computer): no previous value was recorded ($($m.error)); it keeps the hardened value until changed by hand."; continue }
        try { Write-AdhRemoteValues -ComputerName $m.computer -Items @($m.values); $msgs += "$($m.computer): previous registry values restored." }
        catch { $msgs += "$($m.computer): could not restore ($($_.Exception.Message))." }
    }
    $msgs
}

$script:AdhScStart = @{ Automatic = 'auto'; Manual = 'demand'; Disabled = 'disabled'; Boot = 'boot'; System = 'system' }
function Invoke-AdhSc { param([string]$ComputerName, [string[]]$Arguments) Connect-AdhSmb $ComputerName; $o = (sc.exe "\\$ComputerName" @Arguments) -join ' '; if ($LASTEXITCODE -ne 0 -and $o -notmatch 'has not been started|1062') { throw "sc.exe $($Arguments -join ' ') on $($ComputerName): $o" } }

function Invoke-AdhStep {
    param($Step, $Context)
    $p = $Step.params; $srv = $Context.pdc
    switch ($Step.kind) {
        'service' {
            $s = Get-AdhService $p.computer $p.service
            Invoke-AdhSc $p.computer @('config', $p.service, 'start=', 'disabled')
            Invoke-AdhSc $p.computer @('stop', $p.service)
            @{ computer = $p.computer; service = $p.service; startType = $s.startType; status = $s.status }
        }
        'attr' {
            $cur = (Get-ADObject -Identity $p.dn -Properties $p.attr -Server $srv).($p.attr)
            Set-ADObject -Identity $p.dn -Replace @{ $p.attr = $p.value } -Server $srv
            @{ dn = $p.dn; attr = $p.attr; prior = $cur }
        }
        'uac-bit' {
            $cur = [int](Get-ADObject -Identity $p.dn -Properties userAccountControl -Server $srv).userAccountControl
            $new = if ($p.set) { $cur -bor $p.bit } else { $cur -band (-bnot $p.bit) }
            Set-ADObject -Identity $p.dn -Replace @{ userAccountControl = $new } -Server $srv
            @{ dn = $p.dn; bit = $p.bit; wasSet = [bool]($cur -band $p.bit) }
        }
        'spn-remove' { Set-ADObject -Identity $p.dn -Remove @{ servicePrincipalName = [string[]]$p.spns } -Server $srv; @{ dn = $p.dn; spns = $p.spns } }
        'acct-flag' { $cur = (Get-ADUser -Identity $p.dn -Properties AccountNotDelegated -Server $srv).AccountNotDelegated; Set-ADAccountControl -Identity $p.dn -AccountNotDelegated $p.value -Server $srv; @{ dn = $p.dn; prior = [bool]$cur } }
        'group-add' { Set-ADObject -Identity $p.group -Add @{ member = $p.member } -Server $srv; @{ group = $p.group; member = $p.member } }
        'group-remove' { Set-ADObject -Identity $p.group -Remove @{ member = $p.member } -Server $srv; @{ group = $p.group; member = $p.member } }
        'pwpolicy' {
            $c = Get-ADDefaultDomainPasswordPolicy -Server $srv
            Set-ADDefaultDomainPasswordPolicy -Identity $Context.domain.DNSRoot -MinPasswordLength $p.MinPasswordLength -ComplexityEnabled $p.ComplexityEnabled -ReversibleEncryptionEnabled $p.ReversibleEncryptionEnabled -Server $srv
            @{ MinPasswordLength = $c.MinPasswordLength; ComplexityEnabled = $c.ComplexityEnabled; ReversibleEncryptionEnabled = $c.ReversibleEncryptionEnabled }
        }
        'recycle-bin' { Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $p.forest -Server $Context.forest.DomainNamingMaster -Confirm:$false; $null }
        'krbtgt-reset' {
            $fail = @($Context.dcs | ForEach-Object { Get-ADReplicationFailure -Target $_.HostName -ErrorAction SilentlyContinue } | Where-Object { $_.FailureCount -gt 0 })
            if ($fail.Count) { throw "Replication failures exist ($($fail.Count)); fix replication before resetting krbtgt." }
            $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+'
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 64; $rng.GetBytes($b)
            # Built straight into a SecureString, so the new password never exists as a plain string.
            $pw = New-Object Security.SecureString
            foreach ($x in $b) { $pw.AppendChar($chars[$x % $chars.Length]) }
            $pw.MakeReadOnly(); [Array]::Clear($b, 0, $b.Length)
            Set-ADAccountPassword -Identity $p.dn -Reset -NewPassword $pw -Server $srv
            $pw.Dispose(); $pw = $null; $null
        }
        # Update-LapsADSchema has no -Server: on a machine outside the domain run it from a domain-joined admin box instead.
        'laps-schema' { Import-Module LAPS -Verbose:$false; Update-LapsADSchema -Confirm:$false; $null }
        'laps-selfperm' { Import-Module LAPS -Verbose:$false; Set-LapsADComputerSelfPermission -Identity $p.ou -DomainController $srv | Out-Null; $null }
        'tpl-edit' {
            $cur = Get-ADObject -Identity $p.dn -Properties @(Get-AdhMapEntries $p.replace | ForEach-Object Name) -Server $srv
            $prior = [ordered]@{}; $rep = @{}
            foreach ($e in Get-AdhMapEntries $p.replace) { $prior[$e.Name] = ConvertTo-AdhAdValue $cur.($e.Name); $rep[$e.Name] = ConvertTo-AdhAdValue $e.Value }
            Set-ADObject -Identity $p.dn -Replace $rep -Server $srv
            @{ dn = $p.dn; prior = $prior }
        }
        'tpl-supersede' {
            $cur = Get-ADObject -Identity $p.dn -Properties 'msPKI-Supersede-Templates', 'msPKI-Template-Minor-Revision' -Server $srv
            $had = @($cur.'msPKI-Supersede-Templates') -contains $p.name
            $minor = [int]"$($cur.'msPKI-Template-Minor-Revision')"
            if (-not $had) { Set-ADObject -Identity $p.dn -Add @{ 'msPKI-Supersede-Templates' = $p.name } -Replace @{ 'msPKI-Template-Minor-Revision' = $minor + 1 } -Server $srv }
            @{ dn = $p.dn; name = $p.name; added = -not $had; minor = $minor }
        }
        'tpl-new' { New-AdhTemplateCopy -Spec $p.spec -Context $Context }
        default { throw "Unknown step kind $($Step.kind)" }
    }
}

function Undo-AdhStep {
    param($Step, $Context)
    $u = $Step.undo; $srv = $Context.pdc
    if ($null -eq $u) { return "$($Step.target): $($Step.change) cannot be undone." }
    switch ($Step.kind) {
        'service' {
            Invoke-AdhSc $u.computer @('config', $u.service, 'start=', $script:AdhScStart["$($u.startType)"])
            if ($u.status -eq 'Running') { Invoke-AdhSc $u.computer @('start', $u.service) }
            "$($u.computer): $($u.service) set back to $($u.startType), $($u.status)."
        }
        'attr' { if ($null -eq $u.prior) { Set-ADObject -Identity $u.dn -Clear $u.attr -Server $srv } else { Set-ADObject -Identity $u.dn -Replace @{ $u.attr = $u.prior } -Server $srv }; "$($Step.target): $($u.attr) restored to $(if ($null -eq $u.prior) { 'not set' } else { $u.prior })." }
        'uac-bit' {
            $cur = [int](Get-ADObject -Identity $u.dn -Properties userAccountControl -Server $srv).userAccountControl
            $new = if ($u.wasSet) { $cur -bor $u.bit } else { $cur -band (-bnot $u.bit) }
            Set-ADObject -Identity $u.dn -Replace @{ userAccountControl = $new } -Server $srv; "$($Step.target): flag restored."
        }
        'spn-remove' { Set-ADObject -Identity $u.dn -Add @{ servicePrincipalName = [string[]]$u.spns } -Server $srv; "$($Step.target): SPNs restored." }
        'acct-flag' { Set-ADAccountControl -Identity $u.dn -AccountNotDelegated $u.prior -Server $srv; "$($Step.target): AccountNotDelegated set back to $($u.prior)." }
        'group-add' { Set-ADObject -Identity $u.group -Remove @{ member = $u.member } -Server $srv; "$($Step.target): removed from the group again." }
        'group-remove' { Set-ADObject -Identity $u.group -Add @{ member = $u.member } -Server $srv; "$($Step.target): added back to the group." }
        'pwpolicy' { Set-ADDefaultDomainPasswordPolicy -Identity $Context.domain.DNSRoot -MinPasswordLength $u.MinPasswordLength -ComplexityEnabled $u.ComplexityEnabled -ReversibleEncryptionEnabled $u.ReversibleEncryptionEnabled -Server $srv; 'Password policy restored.' }
        'tpl-edit' {
            $rep = @{}; $clear = @()
            foreach ($e in Get-AdhMapEntries $u.prior) { $v = ConvertTo-AdhAdValue $e.Value; if ($null -eq $v) { $clear += $e.Name } else { $rep[$e.Name] = $v } }
            if ($rep.Count) { Set-ADObject -Identity $u.dn -Replace $rep -Server $srv }
            if ($clear.Count) { Set-ADObject -Identity $u.dn -Clear $clear -Server $srv }
            "$($Step.target): template settings restored."
        }
        'tpl-supersede' {
            if ($u.added) { Set-ADObject -Identity $u.dn -Remove @{ 'msPKI-Supersede-Templates' = $u.name } -Replace @{ 'msPKI-Template-Minor-Revision' = [int]$u.minor } -Server $srv }
            "$($Step.target): no longer supersedes $($u.name)."
        }
        'tpl-new' { Remove-AdhTemplateCopy -Undo $u -Context $Context }
        default { "$($Step.target): nothing to undo." }
    }
}
