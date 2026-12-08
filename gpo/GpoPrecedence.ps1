# Offline Group Policy precedence: which GPOs apply to a container (or object) and which one wins each setting.
# Pure functions over the normalized state (see README "GPO module" for the model). Nothing touches the network.
#
# Processing order the client uses, and that this file reproduces:
#   Local -> Site -> Domain -> OU (parent to child). The last GPO applied wins a setting.
#   Within one container, link order N is applied first and link order 1 last (link order 1 wins).
#   Block Inheritance on a container drops the non-enforced links of every container above it (sites included).
#   Enforced links are applied after all non-enforced ones, lowest container first, so the enforced link highest
#   in the tree wins. Block Inheritance does not stop enforced links.
#   A disabled link, or a GPO whose computer/user half is disabled, is skipped.
#   Security filtering: the GPO applies only if the principal (or a group in its token) has Read and Apply Group
#   Policy, and no Deny Apply. Without a principal, ad360 lists who the filter targets and marks it conditional.
#   WMI filters can't be evaluated offline: the GPO is kept and marked conditional. RSoP gives the real answer.
#   Loopback (computer setting UserPolicyMode: 1 = merge, 2 = replace) changes where user settings come from.
#   A GPO linked at more than one container in the chain is applied once, at its highest-precedence position.

Set-StrictMode -Off

$script:GpoApplyRight = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
$script:GpoEveryoneSids = 'S-1-1-0', 'S-1-5-11'   # Everyone, Authenticated Users

function Get-GpoSomType {
    param([string]$Dn)
    if ($Dn -match '^CN=[^,]+,CN=Sites,CN=Configuration,') { 'site' }
    elseif ($Dn -match '^OU=') { 'ou' }
    elseif ($Dn -match '^DC=') { 'domain' }
    else { 'other' }
}

# Parent containers of a DN, top-down, ending with the DN itself if it is a domain or OU.
function Get-GpoDnChain {
    param([string]$Dn)
    $parts = New-Object Collections.ArrayList
    # Split on commas not escaped with a backslash.
    $cur = ''; $esc = $false
    foreach ($ch in $Dn.ToCharArray()) {
        if ($esc) { $cur += $ch; $esc = $false; continue }
        if ($ch -eq '\') { $cur += $ch; $esc = $true; continue }
        if ($ch -eq ',') { [void]$parts.Add($cur.Trim()); $cur = ''; continue }
        $cur += $ch
    }
    if ($cur) { [void]$parts.Add($cur.Trim()) }
    $firstDc = -1
    for ($i = 0; $i -lt $parts.Count; $i++) { if ($parts[$i] -match '^DC=') { $firstDc = $i; break } }
    if ($firstDc -lt 0) { return , @() }
    $chain = @()
    for ($i = $firstDc; $i -ge 0; $i--) {
        $rdn = $parts[$i]
        if ($i -lt $firstDc -and $rdn -notmatch '^OU=') { continue }   # CN= containers can't hold GPO links
        $chain += (@($parts[$i..($parts.Count - 1)]) -join ',')
    }
    , $chain
}

function Get-GpoSomChain {
    param($State, [string]$TargetDn, [string]$Site)
    $somIndex = @{}
    foreach ($s in $State.soms) { $somIndex[$s.dn.ToLowerInvariant()] = $s }
    $chain = @()
    if ($Site) {
        $siteSom = $State.soms | Where-Object { $_.type -eq 'site' -and ($_.name -eq $Site -or $_.dn -eq $Site) } | Select-Object -First 1
        if ($siteSom) { $chain += $siteSom }
    }
    foreach ($dn in (Get-GpoDnChain $TargetDn)) {
        $s = $somIndex[$dn.ToLowerInvariant()]
        if ($s) { $chain += $s }
        else { $chain += [ordered]@{ dn = $dn; type = (Get-GpoSomType $dn); name = ($dn -split ',')[0] -replace '^\w+=', ''; blockInheritance = $false; links = @() } }
    }
    , $chain
}

# Security filtering for one GPO and a set of SIDs (the principal's token). Returns @{ applies; reason }.
function Test-GpoSecurityFilter {
    param($Gpo, [string[]]$Sids)
    $set = @{}; foreach ($s in $Sids) { $set[$s] = $true }
    $allowApply = $false; $allowRead = $false; $denyApply = $null
    foreach ($a in @($Gpo.acl)) {
        if (-not $set[$a.sid]) { continue }
        if ($a.access -eq 'deny' -and $a.applyGroupPolicy) { $denyApply = $a.name }
        if ($a.access -eq 'allow' -and $a.applyGroupPolicy) { $allowApply = $true }
        if ($a.access -eq 'allow' -and $a.read) { $allowRead = $true }
    }
    if ($denyApply) { return @{ applies = $false; reason = "Security filtering: Deny Apply Group Policy for $denyApply" } }
    if (-not $allowApply) { return @{ applies = $false; reason = 'Security filtering: no Apply Group Policy for this principal or its groups' } }
    if (-not $allowRead) { return @{ applies = $false; reason = 'Security filtering: no Read for this principal or its groups' } }
    @{ applies = $true; reason = $null }
}

# Who a GPO's security filter targets, when no principal is given.
function Get-GpoFilterSummary {
    param($Gpo, [string]$Scope)
    $apply = @($Gpo.acl | Where-Object { $_.access -eq 'allow' -and $_.applyGroupPolicy })
    $deny = @($Gpo.acl | Where-Object { $_.access -eq 'deny' -and $_.applyGroupPolicy })
    $everyoneRid = if ($Scope -eq 'computer') { '-515' } else { '-513' }   # Domain Computers / Domain Users
    $all = @($apply | Where-Object { $_.sid -in $script:GpoEveryoneSids -or $_.sid.EndsWith($everyoneRid) }).Count -gt 0
    @{
        trustees    = @($apply | ForEach-Object { if ($_.name) { $_.name } else { $_.sid } })
        denied      = @($deny | ForEach-Object { if ($_.name) { $_.name } else { $_.sid } })
        conditional = (-not $all) -or ($deny.Count -gt 0)
    }
}

# The ordered list of GPOs that apply to a chain, first applied first. Each entry: gpo, som, link, conditional, notes.
function Get-GpoApplyList {
    param($State, $Chain, [ValidateSet('computer', 'user')][string]$Scope, [string[]]$PrincipalSids, [string]$Origin = '')
    $applied = New-Object Collections.ArrayList
    $excluded = New-Object Collections.ArrayList
    $n = @($Chain).Count
    $blockedBy = @{}
    for ($i = 0; $i -lt $n; $i++) {
        for ($j = $i + 1; $j -lt $n; $j++) { if ($Chain[$j].blockInheritance) { $blockedBy[$i] = $Chain[$j].dn; break } }
    }
    $eval = {
        param($link, $som, [int]$idx)
        $g = $State.gpos[$link.gpo]
        $base = [ordered]@{ gpo = $link.gpo; name = if ($g) { $g.name } else { $link.gpoDn }; som = $som.dn; somType = $som.type; linkOrder = $link.order; enforced = [bool]$link.enforced; origin = $Origin }
        if (-not $g) { $base.reason = 'GPO not found (the link points to a deleted GPO)'; [void]$excluded.Add($base); return }
        if (-not $link.enabled) { $base.reason = 'Link disabled'; [void]$excluded.Add($base); return }
        if ($Scope -eq 'computer' -and -not $g.computerEnabled) { $base.reason = 'Computer settings disabled in the GPO'; [void]$excluded.Add($base); return }
        if ($Scope -eq 'user' -and -not $g.userEnabled) { $base.reason = 'User settings disabled in the GPO'; [void]$excluded.Add($base); return }
        if (-not $link.enforced -and $blockedBy.Contains($idx)) { $base.reason = "Blocked by Block Inheritance on $($blockedBy[$idx])"; [void]$excluded.Add($base); return }
        $notes = @()
        $conditional = $false
        if ($PrincipalSids) {
            $f = Test-GpoSecurityFilter $g $PrincipalSids
            if (-not $f.applies) { $base.reason = $f.reason; [void]$excluded.Add($base); return }
        } else {
            $f = Get-GpoFilterSummary $g $Scope
            $base.filter = $f
            if ($f.conditional) { $conditional = $true; $notes += "Security filtering targets: $(@($f.trustees) -join ', ')$(if ($f.denied.Count) { "; denied: $(@($f.denied) -join ', ')" })" }
        }
        if ($g.wmiFilter) {
            $wf = $State.wmiFilters[$g.wmiFilter]
            $conditional = $true
            $notes += "WMI filter '$(if ($wf) { $wf.name } else { $g.wmiFilter })' (not evaluated offline)"
        }
        $base.conditional = $conditional
        $base.notes = $notes
        [void]$applied.Add($base)
    }
    for ($i = 0; $i -lt $n; $i++) {
        foreach ($l in @($Chain[$i].links | Sort-Object { $_.order } -Descending)) { if (-not $l.enforced) { & $eval $l $Chain[$i] $i } }
    }
    for ($i = $n - 1; $i -ge 0; $i--) {
        foreach ($l in @($Chain[$i].links | Sort-Object { $_.order } -Descending)) { if ($l.enforced) { & $eval $l $Chain[$i] $i } }
    }
    # Applied once: keep the last (highest-precedence) occurrence of a GPO.
    $seen = @{}; $final = New-Object Collections.ArrayList
    for ($k = $applied.Count - 1; $k -ge 0; $k--) {
        $e = $applied[$k]
        if ($seen[$e.gpo]) { $e.reason = 'Also linked at a higher-precedence position; applied once there'; [void]$excluded.Add($e); continue }
        $seen[$e.gpo] = $true; [void]$final.Insert(0, $e)
    }
    @{ applied = @($final.ToArray()); excluded = @($excluded.ToArray()) }
}

function Get-GpoEffectiveSettings {
    param($State, $ApplyList, [string]$Scope)
    $byKey = [ordered]@{}
    $count = $ApplyList.Count
    for ($k = 0; $k -lt $count; $k++) {
        $e = $ApplyList[$k]
        $prec = $count - $k
        $g = $State.gpos[$e.gpo]
        foreach ($s in @($g.settings)) {
            if ($s.scope -ne $Scope) { continue }
            $key = Get-GpoSettingKey $s
            if (-not $byKey.Contains($key)) { $byKey[$key] = [ordered]@{ scope = $s.scope; source = $s.source; path = $s.path; name = $s.name; contributors = New-Object Collections.ArrayList } }
            [void]$byKey[$key].contributors.Insert(0, [ordered]@{ gpo = $e.gpo; name = $e.name; som = $e.som; precedence = $prec; value = $s.value; display = $s.display; conditional = [bool]$e.conditional })
        }
    }
    $out = foreach ($key in $byKey.Keys) {
        $r = $byKey[$key]
        $w = $r.contributors[0]
        $o = [ordered]@{ key = $key; scope = $r.scope; source = $r.source; path = $r.path; name = $r.name; value = $w.value; display = $w.display
            winner = [ordered]@{ gpo = $w.gpo; name = $w.name; som = $w.som; precedence = $w.precedence; conditional = $w.conditional }
            contributors = @($r.contributors.ToArray()); notes = @()
        }
        if ((Test-GpoDomainOnlySetting $o) -and (Get-GpoSomType $w.som) -ne 'domain') {
            $o.notes += 'Password, lockout and Kerberos policy for domain accounts come only from GPOs linked at the domain; this value only affects local accounts on the machines in scope.'
        }
        if (@($r.contributors | Where-Object { $_.value -ne $w.value }).Count) { $o.notes += 'Other GPOs set a different value and lose.' }
        $o
    }
    , @($out)
}

# Full answer for one container or object.
#   -Scope computer|user. -Site adds a site's links. -PrincipalSids evaluates security filtering for a real token.
#   -LoopbackComputerDn (+ -ComputerSids): for user scope, apply the loopback mode configured for that computer.
function Resolve-GpoPrecedence {
    param($State, [Parameter(Mandatory)][string]$TargetDn, [ValidateSet('computer', 'user')][string]$Scope = 'computer', [string]$Site,
        [string[]]$PrincipalSids, [string]$LoopbackComputerDn, [string[]]$ComputerSids)
    $chain = Get-GpoSomChain $State $TargetDn $Site
    $list = Get-GpoApplyList -State $State -Chain $chain -Scope $Scope -PrincipalSids $PrincipalSids
    $loop = $null
    if ($Scope -eq 'user' -and $LoopbackComputerDn) {
        $cChain = Get-GpoSomChain $State $LoopbackComputerDn $Site
        $cList = Get-GpoApplyList -State $State -Chain $cChain -Scope computer -PrincipalSids $ComputerSids
        $cSettings = Get-GpoEffectiveSettings $State $cList.applied 'computer'
        $mode = $cSettings | Where-Object { $_.source -eq 'registry.pol/machine' -and $_.path -eq 'HKLM\Software\Policies\Microsoft\Windows\System' -and $_.name -eq 'UserPolicyMode' } | Select-Object -First 1
        if ($mode -and "$($mode.value)" -in '1', '2') {
            $loop = if ("$($mode.value)" -eq '2') { 'replace' } else { 'merge' }
            $fromComputer = Get-GpoApplyList -State $State -Chain $cChain -Scope user -PrincipalSids $PrincipalSids -Origin 'loopback'
            if ($loop -eq 'replace') { $list = $fromComputer }
            else {
                $merged = @($list.applied) + @($fromComputer.applied)
                $seen = @{}; $final = New-Object Collections.ArrayList
                for ($k = $merged.Count - 1; $k -ge 0; $k--) { if (-not $seen[$merged[$k].gpo]) { $seen[$merged[$k].gpo] = $true; [void]$final.Insert(0, $merged[$k]) } }
                $list = @{ applied = @($final.ToArray()); excluded = @($list.excluded) + @($fromComputer.excluded) }
            }
        }
    }
    $applied = @($list.applied)
    $n = $applied.Count
    for ($k = 0; $k -lt $n; $k++) { $applied[$k].precedence = $n - $k }
    $settings = Get-GpoEffectiveSettings $State $applied $Scope
    [ordered]@{
        target    = $TargetDn
        scope     = $Scope
        site      = $Site
        loopback  = $loop
        principal = [bool]$PrincipalSids
        chain     = @($chain | ForEach-Object { [ordered]@{ dn = $_.dn; type = $_.type; blockInheritance = [bool]$_.blockInheritance } })
        applied   = @($applied | Sort-Object { $_.precedence })   # precedence 1 (winner) first, as GPMC shows it
        excluded  = @($list.excluded)
        settings  = $settings
    }
}

# Compare two precedence results for the same target (e.g. now vs. a past commit), setting by setting.
function Compare-GpoResolution {
    param($Old, $New)
    $o = @{}; foreach ($s in @($Old.settings)) { $o[$s.key] = $s }
    $n = @{}; foreach ($s in @($New.settings)) { $n[$s.key] = $s }
    $changes = New-Object Collections.ArrayList
    foreach ($k in $n.Keys) {
        $b = $n[$k]; $a = $o[$k]
        if (-not $a) { [void]$changes.Add([ordered]@{ change = 'added'; key = $k; scope = $b.scope; source = $b.source; path = $b.path; name = $b.name; old = $null; new = $b.value; oldWinner = $null; newWinner = $b.winner.name; newWinnerGpo = $b.winner.gpo }); continue }
        $valueChanged = "$($a.value)" -ne "$($b.value)"
        $winnerChanged = $a.winner.gpo -ne $b.winner.gpo
        if ($valueChanged -or $winnerChanged) {
            [void]$changes.Add([ordered]@{ change = if ($valueChanged) { 'changed' } else { 'winner-changed' }; key = $k; scope = $b.scope; source = $b.source; path = $b.path; name = $b.name
                    old = $a.value; new = $b.value; oldWinner = $a.winner.name; newWinner = $b.winner.name; oldWinnerGpo = $a.winner.gpo; newWinnerGpo = $b.winner.gpo
                })
        }
    }
    foreach ($k in $o.Keys) {
        if (-not $n.Contains($k)) { $a = $o[$k]; [void]$changes.Add([ordered]@{ change = 'removed'; key = $k; scope = $a.scope; source = $a.source; path = $a.path; name = $a.name; old = $a.value; new = $null; oldWinner = $a.winner.name; oldWinnerGpo = $a.winner.gpo; newWinner = $null }) }
    }
    $oa = @($Old.applied | ForEach-Object { $_.gpo }); $na = @($New.applied | ForEach-Object { $_.gpo })
    [ordered]@{
        appliedBefore = @($Old.applied | ForEach-Object { $_.name })
        appliedAfter  = @($New.applied | ForEach-Object { $_.name })
        gposAdded     = @($New.applied | Where-Object { $_.gpo -notin $oa } | ForEach-Object { $_.name })
        gposRemoved   = @($Old.applied | Where-Object { $_.gpo -notin $na } | ForEach-Object { $_.name })
        orderChanged  = (($oa -join ',') -ne ($na -join ',')) -and ((@($oa | Sort-Object) -join ',') -eq (@($na | Sort-Object) -join ','))
        settings      = @($changes.ToArray() | Sort-Object { $_.key })
    }
}

# Raw state diff: what changed in GPOs, links and WMI filters between two snapshots. Used for commit messages.
function Compare-GpoState {
    param($Old, $New)
    $out = New-Object Collections.ArrayList
    $og = if ($Old) { $Old.gpos } else { @{} }
    foreach ($g in $New.gpos.Keys) {
        $b = $New.gpos[$g]; $a = $og[$g]
        if (-not $a) { [void]$out.Add([ordered]@{ kind = 'gpo-created'; gpo = $g; name = $b.name; dn = $b.dn }); continue }
        $fields = @()
        foreach ($f in 'name', 'description', 'computerEnabled', 'userEnabled', 'wmiFilter') { if ("$($a.$f)" -ne "$($b.$f)") { $fields += $f } }
        if ("$($a.versionNumber)" -ne "$($b.versionNumber)") { $fields += 'version' }
        if ((($a.acl | ForEach-Object { "$($_.sid)|$($_.access)|$($_.rights)" }) -join ';') -ne (($b.acl | ForEach-Object { "$($_.sid)|$($_.access)|$($_.rights)" }) -join ';')) { $fields += 'delegation' }
        $sa = @{}; foreach ($s in @($a.settings)) { $sa[(Get-GpoSettingKey $s)] = $s.value }
        $sb = @{}; foreach ($s in @($b.settings)) { $sb[(Get-GpoSettingKey $s)] = $s.value }
        $settingChanges = @()
        foreach ($k in $sb.Keys) { if (-not $sa.Contains($k)) { $settingChanges += [ordered]@{ change = 'added'; key = $k; new = $sb[$k] } } elseif ("$($sa[$k])" -ne "$($sb[$k])") { $settingChanges += [ordered]@{ change = 'changed'; key = $k; old = $sa[$k]; new = $sb[$k] } } }
        foreach ($k in $sa.Keys) { if (-not $sb.Contains($k)) { $settingChanges += [ordered]@{ change = 'removed'; key = $k; old = $sa[$k] } } }
        if ($fields.Count -or $settingChanges.Count) {
            [void]$out.Add([ordered]@{ kind = 'gpo-changed'; gpo = $g; name = $b.name; dn = $b.dn; fields = $fields; versionBefore = $a.versionNumber; versionAfter = $b.versionNumber; settings = $settingChanges })
        }
    }
    foreach ($g in $og.Keys) { if (-not $New.gpos.Contains($g)) { [void]$out.Add([ordered]@{ kind = 'gpo-deleted'; gpo = $g; name = $og[$g].name; dn = $og[$g].dn }) } }
    $os = @{}; if ($Old) { foreach ($s in $Old.soms) { $os[$s.dn.ToLowerInvariant()] = $s } }
    $ns = @{}; foreach ($s in $New.soms) { $ns[$s.dn.ToLowerInvariant()] = $s }
    $linkText = { param($s) (@($s.links | ForEach-Object { "$($_.gpo):$($_.order):$([int][bool]$_.enabled):$([int][bool]$_.enforced)" }) -join ';') + "|block=$([int][bool]$s.blockInheritance)" }
    foreach ($k in $ns.Keys) {
        $b = $ns[$k]; $a = $os[$k]
        if (-not $a) { if (@($b.links).Count -or $b.blockInheritance) { [void]$out.Add([ordered]@{ kind = 'links-changed'; som = $b.dn; before = ''; after = (& $linkText $b) }) }; continue }
        $ta = & $linkText $a; $tb = & $linkText $b
        if ($ta -ne $tb) { [void]$out.Add([ordered]@{ kind = 'links-changed'; som = $b.dn; before = $ta; after = $tb }) }
    }
    foreach ($k in $os.Keys) { if (-not $ns.Contains($k) -and @($os[$k].links).Count) { [void]$out.Add([ordered]@{ kind = 'links-changed'; som = $os[$k].dn; before = (& $linkText $os[$k]); after = '(container deleted)' }) } }
    $ow = if ($Old) { $Old.wmiFilters } else { @{} }
    foreach ($w in $New.wmiFilters.Keys) { $b = $New.wmiFilters[$w]; $a = $ow[$w]; if (-not $a -or (($a.queries | ConvertTo-Json -Compress) -ne ($b.queries | ConvertTo-Json -Compress)) -or $a.name -ne $b.name) { [void]$out.Add([ordered]@{ kind = 'wmi-filter-changed'; id = $w; name = $b.name }) } }
    foreach ($w in $ow.Keys) { if (-not $New.wmiFilters.Contains($w)) { [void]$out.Add([ordered]@{ kind = 'wmi-filter-deleted'; id = $w; name = $ow[$w].name }) } }
    # Unrolled on purpose: callers collect it with @().
    $out.ToArray()
}
