# On-demand RSoP for one machine over WMI/DCOM (not WinRM): what the machine actually applied at its last
# Group Policy refresh, read from the RSoP logging namespaces (root\rsop\computer and root\rsop\user\<SID>).
# Needs the "Windows Management Instrumentation (WMI-In)" firewall rule on the target and admin rights there.

Set-StrictMode -Off

function New-GpoCimSession {
    param([string]$ComputerName, [pscredential]$Credential)
    $opt = New-CimSessionOption -Protocol Dcom
    $p = @{ ComputerName = $ComputerName; SessionOption = $opt; ErrorAction = 'Stop' }
    if ($Credential) { $p.Credential = $Credential }
    New-CimSession @p
}

function Get-GpoGuidFromDn { param([string]$Dn) if ("$Dn" -match '(\{[0-9A-Fa-f\-]{36}\})') { $Matches[1].ToUpperInvariant() } else { $Dn } }

# Applied GPOs (in the order the machine applied them) and the winning registry and security settings.
# -UserSid reads a user's half instead (root\rsop\user\<SID with - replaced by _>).
function Get-GpoRsop {
    param([Parameter(Mandatory)][string]$ComputerName, [pscredential]$Credential, [string]$UserSid)
    $cs = New-GpoCimSession $ComputerName $Credential
    try {
        $ns = if ($UserSid) { "root\rsop\user\$($UserSid.Replace('-', '_'))" } else { 'root\rsop\computer' }
        $q = { param($class, $filter) $p = @{ CimSession = $cs; Namespace = $ns; ClassName = $class; ErrorAction = 'Stop' }; if ($filter) { $p.Filter = $filter }; @(Get-CimInstance @p) }
        $gpos = @{}
        foreach ($g in (& $q 'RSOP_GPO')) { $gpos[$g.id] = $g }
        $soms = @{}
        foreach ($s in (& $q 'RSOP_SOM')) { $soms[$s.id] = $s }
        $links = @(& $q 'RSOP_GPLink' | Where-Object { $_.appliedOrder -gt 0 } | Sort-Object appliedOrder)
        $applied = foreach ($l in $links) {
            # GPO and SOM are WMI references: RSOP_GPO.id="..." / RSOP_SOM.id="...",reason=...
            $gid = if ("$($l.GPO)" -match 'id="([^"]+)"') { $Matches[1] } else { "$($l.GPO)" }
            $sid = if ("$($l.SOM)" -match 'id="([^"]+)"') { $Matches[1] } else { "$($l.SOM)" }
            $g = $gpos[$gid]
            [ordered]@{
                appliedOrder  = [int]$l.appliedOrder
                gpo           = Get-GpoGuidFromDn $gid
                name          = if ($g) { $g.name } else { $gid }
                som           = $sid
                linkOrder     = [int]$l.linkOrder
                enforced      = [bool]$l.noOverride
                filterAllowed = if ($g) { [bool]$g.filterAllowed } else { $null }
                accessDenied  = if ($g) { [bool]$g.accessDenied } else { $null }
            }
        }
        $site = ($soms.Values | Where-Object { $_.type -eq 1 } | Select-Object -First 1).id
        $reg = foreach ($r in (& $q 'RSOP_RegistryPolicySetting' 'precedence = 1')) {
            [ordered]@{ path = $r.registryKey; name = $r.valueName; gpo = Get-GpoGuidFromDn $r.GPOID; deleted = [bool]$r.deleted }
        }
        $sec = @()
        foreach ($cls in 'RSOP_SecuritySettingNumeric', 'RSOP_SecuritySettingBoolean', 'RSOP_SecuritySettingString') {
            try { foreach ($s in (& $q $cls 'precedence = 1')) { $sec += [ordered]@{ name = $s.KeyName; value = "$($s.Setting)"; gpo = Get-GpoGuidFromDn $s.GPOID } } } catch { }
        }
        try { foreach ($s in (& $q 'RSOP_UserPrivilegeRight' 'precedence = 1')) { $sec += [ordered]@{ name = $s.UserRight; value = (@($s.AccountList) -join ', '); gpo = Get-GpoGuidFromDn $s.GPOID } } } catch { }
        try { foreach ($s in (& $q 'RSOP_AuditPolicy' 'precedence = 1')) { $sec += [ordered]@{ name = $s.Category; value = "$([int][bool]$s.Success + 2 * [int][bool]$s.Failure)"; gpo = Get-GpoGuidFromDn $s.GPOID } } } catch { }
        [ordered]@{
            computer  = $ComputerName
            namespace = $ns
            site      = $site
            readAt    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            applied   = @($applied)
            registry  = @($reg)
            security  = @($sec)
        }
    } finally { Remove-CimSession $cs -ErrorAction SilentlyContinue }
}

# Compare the machine's real RSoP with ad360's calculation for the same machine.
function Compare-GpoRsop {
    param($Rsop, $Calculated)
    $rs = @($Rsop.applied | Where-Object { $_.gpo -match '^\{' } | Sort-Object { $_.appliedOrder } | ForEach-Object { $_.gpo })
    $ca = @($Calculated.applied | Sort-Object { $_.precedence } -Descending | ForEach-Object { $_.gpo })
    $mismatch = @()
    $calc = @{}
    foreach ($s in $Calculated.settings) { if ($s.source -like 'registry.pol/*') { $calc["$($s.path)|$($s.name)".ToLowerInvariant()] = $s } }
    foreach ($r in $Rsop.registry) {
        $hive = if ($Rsop.namespace -like 'root\rsop\user*') { 'HKCU' } else { 'HKLM' }
        $k = "$hive\$($r.path)|$($r.name)".ToLowerInvariant()
        $c = $calc[$k]
        if (-not $c) { $mismatch += [ordered]@{ setting = "$hive\$($r.path)\$($r.name)"; rsopWinner = $r.gpo; calculatedWinner = $null; note = 'Applied on the machine; not in the calculation (WMI filter, local policy or a GPO change since the last refresh)' } }
        elseif ($c.winner.gpo -ne $r.gpo) { $mismatch += [ordered]@{ setting = "$hive\$($r.path)\$($r.name)"; rsopWinner = $r.gpo; calculatedWinner = $c.winner.gpo; note = 'Different winning GPO' } }
    }
    [ordered]@{
        sameGpoOrder      = (($rs -join ',') -eq ($ca -join ','))
        rsopOrder         = $rs
        calculatedOrder   = $ca
        onlyInRsop        = @($rs | Where-Object { $_ -notin $ca })
        onlyInCalculation = @($ca | Where-Object { $_ -notin $rs })
        settingMismatches = $mismatch
    }
}
