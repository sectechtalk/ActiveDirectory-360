# Overlap detector: compares Connect Sync's AD scope with Cloud Sync's scope and counts objects both engines claim.
# Reads the JSON the other collectors wrote, plus a read-only AD count per overlapping container.

. "$PSScriptRoot\Common.ps1"
$ErrorActionPreference = 'Stop'
$cfg = Get-Ad360Config
$findings = New-Object System.Collections.ArrayList
Import-Module ActiveDirectory -Verbose:$false

$cs = Read-Ad360Data 'connect-sync'
$cl = Read-Ad360Data 'cloud-sync'

# Connect scope
$connectScope = @()
if ($cs -and $cs.installed) {
    foreach ($c in $cs.connectors | Where-Object { $_.type -eq 'AD' }) {
        foreach ($p in $c.scope) { $connectScope += [pscustomobject]@{ connector = $c.name; partition = $p.partition; include = @($p.include); exclude = @($p.exclude) } }
    }
}

# Cloud Sync scope: from Graph when available, else the assumption in config.json
$cloudSource = 'graph'
$cloudContainers = @()
$cloudAllDomain = $false
$cloudGroups = @()
$jobs = @()
if ($cl -and $cl.cloud.connected) { $jobs = @($cl.cloud.jobs | Where-Object { $_.template -eq 'AD2AADProvisioning' }) }
if ($jobs.Count) {
    foreach ($j in $jobs) {
        $cloudContainers += @($j.scopeContainers)
        $cloudGroups += @($j.scopeGroups)
        if (-not @($j.scopeContainers).Count -and -not @($j.scopeGroups).Count) { $cloudAllDomain = $true }
    }
} else {
    $cloudSource = 'assumed'
    $cloudContainers = @($cfg.cloudSync.assumedScopeContainers)
}
$cloudContainers = @($cloudContainers | Where-Object { $_ } | Sort-Object -Unique)
if ($cloudAllDomain) { $cloudContainers = @((Get-ADDomain -Server $cfg.domain).DistinguishedName) }

function Test-InConnectScope([string]$dn) {
    foreach ($s in $connectScope) {
        # Partition names come back as DNS names (contoso.example), so match on the inclusion/exclusion DNs only.
        $inc = @($s.include | Where-Object { Test-Ad360DnUnder $dn $_ })
        $exc = @($s.exclude | Where-Object { Test-Ad360DnUnder $dn $_ })
        if ($inc.Count -and -not $exc.Count) { return $s.connector }
    }
    $null
}

$overlaps = @()
foreach ($dn in $cloudContainers) {
    $conn = Test-InConnectScope $dn
    $entry = [pscustomobject]@{ container = $dn; inConnectScope = [bool]$conn; connector = $conn; users = 0; groups = 0; contacts = 0; sampleObjects = @(); error = $null }
    if ($conn) {
        try {
            $objs = @(Get-ADObject -Server $cfg.domain -SearchBase $dn -SearchScope Subtree -LDAPFilter '(|(&(objectCategory=person)(objectClass=user))(objectClass=group)(objectClass=contact))' -Properties objectClass, sAMAccountName, userPrincipalName)
            # Remove objects under a Connect exclusion nested inside this container
            $excl = @($connectScope | ForEach-Object { $_.exclude } | Where-Object { $_ -and (Test-Ad360DnUnder $_ $dn) })
            $objs = @($objs | Where-Object { $o = $_; -not ($excl | Where-Object { Test-Ad360DnUnder $o.DistinguishedName $_ }) })
            $entry.users = @($objs | Where-Object { $_.ObjectClass -eq 'user' }).Count
            $entry.groups = @($objs | Where-Object { $_.ObjectClass -eq 'group' }).Count
            $entry.contacts = @($objs | Where-Object { $_.ObjectClass -eq 'contact' }).Count
            $entry.sampleObjects = @($objs | Select-Object -First 30 | ForEach-Object { [pscustomobject]@{ name = $_.Name; class = $_.ObjectClass; upn = $_.userPrincipalName; dn = $_.DistinguishedName } })
        } catch { $entry.error = $_.Exception.Message }
    }
    $overlaps += $entry
}

$overlapping = @($overlaps | Where-Object inConnectScope)
$objCount = ($overlapping | Measure-Object users -Sum).Sum + ($overlapping | Measure-Object groups -Sum).Sum + ($overlapping | Measure-Object contacts -Sum).Sum
$noFlow = @()
if ($cs -and $cs.rules) { $noFlow = @($cs.rules.noFlowRules) }
$staging = [bool]($cs -and $cs.settings.stagingMode)

$state = 'none'
if ($overlapping.Count) {
    $where = ($overlapping | ForEach-Object { $_.container }) -join '; '
    $basis = if ($cloudSource -eq 'assumed') { ' Cloud Sync scope is taken from config.json because Graph is not signed in, so confirm it.' } else { '' }
    if ($noFlow.Count) {
        $state = 'mitigated'
        [void]$findings.Add((New-Ad360Finding -Severity info -Area 'Overlap' -Title "Scopes overlap on $objCount object(s), with no-flow rules in place" -Detail "Connect has $($noFlow.Count) cloudNoFlow/JoinNoFlow rule(s): $($noFlow -join ', '). That matches Microsoft's supported pilot pattern. Containers: $where.$basis"))
    } elseif ($staging) {
        $state = 'latent'
        [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Overlap' -Title "Both engines claim $objCount object(s); only staging mode prevents a conflict" -Detail "Connect Sync's scope includes $where, which Cloud Sync provisions. If Connect leaves staging mode, two engines export the same objects, which Microsoft does not support. Exclude these OUs from Connect, or add cloudNoFlow/JoinNoFlow rules, first.$basis"))
    } else {
        $state = 'active'
        [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Overlap' -Title "Both engines are actively exporting $objCount shared object(s)" -Detail "Connect Sync (not in staging) and Cloud Sync both cover $where. Microsoft supports both engines in one domain only with mutually exclusive scopes. Fix the scope now.$basis"))
    }
} elseif ($cloudContainers.Count) {
    [void]$findings.Add((New-Ad360Finding -Severity ok -Area 'Overlap' -Title 'Connect Sync and Cloud Sync scopes do not overlap' -Detail ''))
}

$result = [pscustomobject]@{
    collectedAt = ConvertTo-Ad360Utc (Get-Date)
    state = $state
    cloudScopeSource = $cloudSource
    cloudAllDomain = $cloudAllDomain
    cloudGroups = @($cloudGroups | Sort-Object -Unique)
    connectScope = $connectScope
    connectStaging = $staging
    noFlowRules = $noFlow
    containers = $overlaps
    overlappingObjects = $objCount
    findings = @($findings)
}
Write-Ad360Data -Name 'overlap' -Object $result
$result
