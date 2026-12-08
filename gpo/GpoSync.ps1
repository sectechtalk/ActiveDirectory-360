# Orchestrates one GPO sync: full pull the first time, then only what changed since the saved USN checkpoint.
#   1. Connect (signed + sealed LDAP) to the DC from config.gpo.server, or the domain when that is empty.
#   2. Full pull when there is no cache, the DC or its invocationId changed (USNs are per DC), or the daily
#      full re-check is due (config.gpo.fullResyncHours, default 24; it catches SYSVOL edits that skipped the
#      version bump). Otherwise ask the DC for objects with uSNChanged above the checkpoint.
#   3. Re-read SYSVOL only for GPOs whose versionNumber or CSE list changed (or whose SYSVOL lagged last time).
#   4. Diff against the cache, attribute each change (metadata + 5136), commit to the history repo,
#      save the cache and checkpoint, and write data\gpo.json (+ data\gpo-effective.json) for the web page.

Set-StrictMode -Off

foreach ($f in 'GpoYaml.ps1', 'GpoParsers.ps1', 'GpoPrecedence.ps1', 'GpoLdap.ps1', 'GpoSysvol.ps1', 'GpoWho.ps1', 'GpoHistory.ps1', 'GpoRsop.ps1') { . (Join-Path $PSScriptRoot $f) }

# ConvertFrom-Json in 5.1 has no -AsHashtable; the engine indexes with ['key'], so convert.
function ConvertTo-GpoHashtable {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [string] -or $InputObject.GetType().IsPrimitive -or $InputObject -is [decimal] -or $InputObject -is [datetime]) { return $InputObject }
    if ($InputObject -is [Collections.IDictionary]) { $h = [ordered]@{}; foreach ($k in $InputObject.Keys) { $h[$k] = ConvertTo-GpoHashtable $InputObject[$k] }; return $h }
    if ($InputObject -is [Collections.IEnumerable]) { return , @(foreach ($i in $InputObject) { ConvertTo-GpoHashtable $i }) }
    if ($InputObject.PSObject.BaseObject -is [Management.Automation.PSCustomObject]) { $h = [ordered]@{}; foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-GpoHashtable $p.Value }; return $h }
    $InputObject
}

function Get-GpoConfig {
    param($Cfg)
    $g = $Cfg.gpo
    $root = Get-Ad360Root
    $val = { param($name, $default) if ($g -and $null -ne $g.$name -and "$($g.$name)" -ne '') { $g.$name } else { $default } }
    $server = & $val 'server' $(if ($Cfg.hardening -and $Cfg.hardening.server) { $Cfg.hardening.server } elseif ($env:USERDNSDOMAIN) { $env:USERDNSDOMAIN.ToLowerInvariant() } else { $Cfg.domain })
    $credFile = & $val 'credentialFile' $(if ($Cfg.hardening) { $Cfg.hardening.credentialFile } else { $null })
    $hist = & $val 'historyPath' 'data\gpo-history'
    if (-not [IO.Path]::IsPathRooted($hist)) { $hist = Join-Path $root $hist }
    [ordered]@{
        enabled            = [bool](& $val 'enabled' $true)
        server             = [string]$server
        credentialFile     = $credFile
        historyPath        = $hist
        historyRemote      = [string](& $val 'historyRemote' '')
        fullResyncHours    = [int](& $val 'fullResyncHours' 24)
        watch              = [bool](& $val 'watch' $true)
        safetyPollMinutes  = [int](& $val 'safetyPollMinutes' 15)
        debounceSeconds    = [int](& $val 'debounceSeconds' 10)
        readSecurityLog    = [bool](& $val 'readSecurityLog' $true)
        writeEffective     = [bool](& $val 'writeEffective' $true)
        culture            = [string](& $val 'culture' 'en-US')
        cacheDir           = Join-Path (Get-Ad360DataDir) 'gpo-cache'
    }
}

function Get-GpoCredential {
    param($GCfg)
    if (-not $GCfg.credentialFile) { return $null }
    Import-Clixml ([Environment]::ExpandEnvironmentVariables([string]$GCfg.credentialFile))
}

function Read-GpoCache {
    param($GCfg)
    $p = Join-Path $GCfg.cacheDir 'state.json'
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    try { ConvertTo-GpoHashtable (Get-Content -Raw -LiteralPath $p | ConvertFrom-Json) } catch { Write-Warning "GPO cache unreadable, doing a full pull: $($_.Exception.Message)"; $null }
}

function Save-GpoCache {
    param($GCfg, $State)
    if (-not (Test-Path -LiteralPath $GCfg.cacheDir)) { New-Item -ItemType Directory -Path $GCfg.cacheDir -Force | Out-Null }
    $p = Join-Path $GCfg.cacheDir 'state.json'
    [IO.File]::WriteAllText("$p.tmp", ($State | ConvertTo-Json -Depth 20 -Compress), (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath "$p.tmp" -Destination $p -Force
}

function Get-GpoFullState {
    param($Ctx)
    $usn = Get-GpoHighestUsn $Ctx          # read first, so nothing written during the pull is missed next time
    $gpos = Get-GpoContainers $Ctx
    foreach ($g in $gpos.Values) { Read-GpoSysvol $Ctx $g }
    [ordered]@{
        meta       = [ordered]@{ dc = $Ctx.dc; invocationId = $Ctx.invocationId; usn = $usn; domainDn = $Ctx.domainDn; configDn = $Ctx.configDn; dnsDomain = $Ctx.dnsDomain; netbios = $Ctx.netbios; collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); fullAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); mode = 'full' }
        gpos       = $gpos
        soms       = Get-GpoSoms $Ctx
        wmiFilters = Get-GpoWmiFilters $Ctx
        sidNames   = $Ctx.sidNames
    }
}

function Get-GpoIncrementalState {
    param($Ctx, $Cache)
    $usn = Get-GpoHighestUsn $Ctx
    $changed = Get-GpoChangedSince $Ctx ([int64]$Cache.meta.usn)
    $state = [ordered]@{ meta = $Cache.meta; gpos = @{}; soms = @($Cache.soms); wmiFilters = @{}; sidNames = $Ctx.sidNames }
    foreach ($k in $Cache.gpos.Keys) { $state.gpos[$k] = $Cache.gpos[$k] }
    foreach ($k in $Cache.wmiFilters.Keys) { $state.wmiFilters[$k] = $Cache.wmiFilters[$k] }
    $byObjGuid = @{}; foreach ($g in $state.gpos.Values) { $byObjGuid[$g.objectGuid] = $g.guid }
    $reread = @{}
    foreach ($c in @($changed | Where-Object { $_.class -eq 'gpo' })) {
        if ($c.deleted) { $gg = $byObjGuid[$c.objectGuid]; if ($gg) { $state.gpos.Remove($gg) }; continue }
        foreach ($g in (Get-GpoContainers $Ctx $c.dn).Values) {
            $old = $state.gpos[$g.guid]
            $needSysvol = (-not $old) -or ($old.versionNumber -ne $g.versionNumber) -or (-not $old.sysvolInSync) -or
                ((@($old.machineExtensions | ForEach-Object { $_.cse }) -join ',') -ne (@($g.machineExtensions | ForEach-Object { $_.cse }) -join ',')) -or
                ((@($old.userExtensions | ForEach-Object { $_.cse }) -join ',') -ne (@($g.userExtensions | ForEach-Object { $_.cse }) -join ','))
            if ($needSysvol) { Read-GpoSysvol $Ctx $g; $reread[$g.guid] = $true }
            else { foreach ($k in 'settings', 'files', 'description', 'sysvolVersion', 'sysvolInSync', 'sysvolError') { $g[$k] = $old[$k] } }
            $state.gpos[$g.guid] = $g
        }
    }
    # GPOs whose SYSVOL lagged behind AD last time: try again.
    foreach ($g in @($state.gpos.Values | Where-Object { $_.sysvolInSync -eq $false -and -not $reread[$_.guid] })) { Read-GpoSysvol $Ctx $g }
    if (@($changed | Where-Object { $_.class -eq 'som' }).Count) { $state.soms = Get-GpoSoms $Ctx }
    if (@($changed | Where-Object { $_.class -eq 'wmi' }).Count) { $state.wmiFilters = Get-GpoWmiFilters $Ctx }
    $state.meta = [ordered]@{}
    foreach ($k in $Cache.meta.Keys) { $state.meta[$k] = $Cache.meta[$k] }
    $state.meta.usn = $usn
    $state.meta.collectedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $state.meta.mode = 'incremental'
    $state.meta.changedObjects = @($changed).Count
    $state
}

# Findings for the Overview page.
function Get-GpoFindings {
    param($State, $Status)
    $f = @()
    $secret = @($State.gpos.Values | Where-Object { @($_.settings | Where-Object { $_.type -eq 'preference:secret' }).Count })
    if ($secret.Count) { $f += New-Ad360Finding -Severity bad -Area 'Group Policy' -Title "$($secret.Count) GPO(s) store a password in Group Policy Preferences (cpassword, MS14-025)" -Detail (($secret | ForEach-Object { $_.name }) -join '; ') }
    $lag = @($State.gpos.Values | Where-Object { $_.sysvolInSync -eq $false })
    if ($lag.Count) { $f += New-Ad360Finding -Severity warn -Area 'Group Policy' -Title "$($lag.Count) GPO(s) have a SYSVOL version that differs from AD" -Detail (($lag | ForEach-Object { "$($_.name) (AD $($_.versionNumber), SYSVOL $($_.sysvolVersion))" }) -join '; ') }
    $missing = @(foreach ($s in $State.soms) { foreach ($l in @($s.links)) { if (-not $State.gpos.Contains($l.gpo)) { "$($s.dn) -> $($l.gpoDn)" } } })
    if ($missing.Count) { $f += New-Ad360Finding -Severity warn -Area 'Group Policy' -Title "$($missing.Count) link(s) point to GPOs that no longer exist" -Detail ($missing -join '; ') }
    $linked = @{}; foreach ($s in $State.soms) { foreach ($l in @($s.links)) { $linked[$l.gpo] = $true } }
    $unlinked = @($State.gpos.Values | Where-Object { -not $linked[$_.guid] })
    if ($unlinked.Count) { $f += New-Ad360Finding -Severity info -Area 'Group Policy' -Title "$($unlinked.Count) GPO(s) are not linked anywhere" -Detail (($unlinked | ForEach-Object { $_.name } | Sort-Object) -join '; ') }
    $noApply = @($State.gpos.Values | Where-Object { $linked[$_.guid] -and -not @($_.acl | Where-Object { $_.access -eq 'allow' -and $_.applyGroupPolicy }).Count })
    if ($noApply.Count) { $f += New-Ad360Finding -Severity warn -Area 'Group Policy' -Title "$($noApply.Count) linked GPO(s) apply to nobody (no Apply Group Policy permission)" -Detail (($noApply | ForEach-Object { $_.name }) -join '; ') }
    $noRead = @($State.gpos.Values | Where-Object { $linked[$_.guid] -and $_.userEnabled -and -not @($_.acl | Where-Object { $_.access -eq 'allow' -and $_.read -and ($_.sid -in 'S-1-5-11', 'S-1-1-0' -or $_.sid.EndsWith('-515')) }).Count })
    if ($noRead.Count) { $f += New-Ad360Finding -Severity warn -Area 'Group Policy' -Title "$($noRead.Count) GPO(s) don't give computers Read (MS16-072): their user settings won't apply" -Detail (($noRead | ForEach-Object { $_.name }) -join '; ') }
    if ($Status.hashDrift.Count) { $f += New-Ad360Finding -Severity warn -Area 'Group Policy' -Title "SYSVOL files changed without a GPO version change" -Detail ($Status.hashDrift -join '; ') }
    if ($Status.whoErrors.Count) { $f += New-Ad360Finding -Severity info -Area 'Group Policy' -Title 'Who-changed lookups could not read some DC Security logs' -Detail (($Status.whoErrors | Select-Object -First 5) -join '; ') }
    if ($Status.historyError) { $f += New-Ad360Finding -Severity warn -Area 'Group Policy' -Title 'GPO history could not be committed' -Detail $Status.historyError }
    , $f
}

# The tree the web page shows (GPMC-like): domain -> OUs nested, sites separately; links and applied order per node.
function Get-GpoTree {
    param($State)
    $byParent = @{}
    $domain = $State.soms | Where-Object { $_.type -eq 'domain' } | Select-Object -First 1
    foreach ($s in @($State.soms | Where-Object { $_.type -eq 'ou' })) {
        $parent = $s.dn.Substring($s.dn.IndexOf(',') + 1)
        # Walk up past CN= containers to the nearest OU or the domain.
        while ($parent -and $parent -notmatch '^(OU|DC)=') { $parent = $parent.Substring($parent.IndexOf(',') + 1) }
        $k = $parent.ToLowerInvariant()
        if (-not $byParent.Contains($k)) { $byParent[$k] = @() }
        $byParent[$k] += $s
    }
    $node = $null
    $node = {
        param($som)
        $links = @($som.links | ForEach-Object { $g = $State.gpos[$_.gpo]; [ordered]@{ gpo = $_.gpo; name = if ($g) { $g.name } else { '(missing GPO)' }; order = $_.order; enabled = [bool]$_.enabled; enforced = [bool]$_.enforced } })
        $c = Resolve-GpoPrecedence -State $State -TargetDn $som.dn -Scope computer
        $u = Resolve-GpoPrecedence -State $State -TargetDn $som.dn -Scope user
        [ordered]@{
            dn = $som.dn; name = $som.name; type = $som.type; blockInheritance = [bool]$som.blockInheritance; links = $links
            applied = [ordered]@{
                computer = @($c.applied | ForEach-Object { [ordered]@{ precedence = $_.precedence; gpo = $_.gpo; name = $_.name; som = $_.som; enforced = $_.enforced; conditional = [bool]$_.conditional } })
                user     = @($u.applied | ForEach-Object { [ordered]@{ precedence = $_.precedence; gpo = $_.gpo; name = $_.name; som = $_.som; enforced = $_.enforced; conditional = [bool]$_.conditional } })
            }
            children = @($byParent[$som.dn.ToLowerInvariant()] | Where-Object { $_ } | Sort-Object { $_.name } | ForEach-Object { & $node $_ })
        }
    }
    [ordered]@{
        domain = if ($domain) { & $node $domain } else { $null }
        sites  = @($State.soms | Where-Object { $_.type -eq 'site' } | ForEach-Object { [ordered]@{ dn = $_.dn; name = $_.name; links = @($_.links | ForEach-Object { $g = $State.gpos[$_.gpo]; [ordered]@{ gpo = $_.gpo; name = if ($g) { $g.name } else { '(missing GPO)' }; order = $_.order; enabled = [bool]$_.enabled; enforced = [bool]$_.enforced } }) } })
    }
}

# Like Write-Ad360Data, but deep enough for the nested OU tree.
function Write-GpoData {
    param([string]$Name, $Object)
    $dir = Get-Ad360DataDir
    $tmp = Join-Path $dir "$Name.json.tmp"
    [IO.File]::WriteAllText($tmp, ($Object | ConvertTo-Json -Depth 60 -Compress), (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination (Join-Path $dir "$Name.json") -Force
}

function Write-GpoWebData {
    param($State, $GCfg, $Status, $Findings)
    $gpos = @($State.gpos.Values | Sort-Object { $_.name } | ForEach-Object {
            $h = ConvertTo-GpoHistoryGpo $_ $State
            $h.settingCount = @($_.settings).Count
            $h.settings = @($_.settings)
            $h.sysvolInSync = $_.sysvolInSync
            $h.lastChange = $_.lastChange
            $h
        })
    Write-GpoData -Name 'gpo' -Object ([pscustomobject]@{
            collectedAt = $State.meta.collectedAt
            mode        = $State.meta.mode
            dc          = $State.meta.dc
            usn         = $State.meta.usn
            fullAt      = $State.meta.fullAt
            domain      = $State.meta.dnsDomain
            history     = [pscustomobject]@{ path = $GCfg.historyPath; remote = $GCfg.historyRemote; lastCommit = $Status.commit; error = $Status.historyError }
            who         = [pscustomobject]@{ readSecurityLog = $GCfg.readSecurityLog; eventsRead = $Status.eventsRead; errors = @($Status.whoErrors) }
            changes     = @($Status.changes)
            tree        = Get-GpoTree $State
            gpos        = $gpos
            wmiFilters  = @($State.wmiFilters.Values)
            findings    = $Findings
        })
    if ($GCfg.writeEffective) {
        $eff = foreach ($s in @($State.soms | Where-Object { $_.type -in 'domain', 'ou' })) {
            [ordered]@{
                dn       = $s.dn
                computer = @((Resolve-GpoPrecedence -State $State -TargetDn $s.dn -Scope computer).settings | ForEach-Object { [ordered]@{ key = $_.key; source = $_.source; path = $_.path; name = $_.name; value = $_.value; display = $_.display; winner = $_.winner.name; winnerGpo = $_.winner.gpo; contributors = @($_.contributors).Count; notes = @($_.notes) } })
                user     = @((Resolve-GpoPrecedence -State $State -TargetDn $s.dn -Scope user).settings | ForEach-Object { [ordered]@{ key = $_.key; source = $_.source; path = $_.path; name = $_.name; value = $_.value; display = $_.display; winner = $_.winner.name; winnerGpo = $_.winner.gpo; contributors = @($_.contributors).Count; notes = @($_.notes) } })
            }
        }
        Write-GpoData -Name 'gpo-effective' -Object ([pscustomobject]@{ collectedAt = $State.meta.collectedAt; containers = @($eff) })
    }
}

# Explain-text catalog for the pop-out panel: ADMX/ADML from the Central Store + the bundled security catalog.
# Rebuilt only when the PolicyDefinitions folder changes.
function Update-GpoCatalog {
    param($Ctx, $GCfg)
    $pd = Get-GpoPolicyDefinitionsPath $Ctx
    $files = @(Get-ChildItem -LiteralPath $pd -Filter *.admx -File -ErrorAction SilentlyContinue)
    $stamp = "$pd|$($files.Count)|$((($files | Measure-Object -Property Length -Sum).Sum))|$((($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc).Ticks)"
    $existing = Read-Ad360Data 'gpo-catalog'
    if ($existing -and $existing.stamp -eq $stamp) { return }
    $admx = Build-GpoAdmxCatalog -Path $pd -Culture $GCfg.culture
    $sec = Read-GpoYamlFile (Join-Path $PSScriptRoot 'catalog\security-settings.yaml')
    Write-GpoData -Name 'gpo-catalog' -Object ([pscustomobject]@{ stamp = $stamp; policyDefinitions = $pd; builtAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); admx = $admx; security = $sec })
}

# One sync. Returns a status object. -Full forces a full pull.
function Invoke-GpoSync {
    param([switch]$Full, [switch]$NoHistory, [string]$Server, [pscredential]$Credential)
    $cfg = Get-Ad360Config
    $g = Get-GpoConfig $cfg
    if ($Server) { $g.server = $Server }
    $status = [ordered]@{ mode = $null; changes = @(); commit = $null; historyError = $null; eventsRead = 0; whoErrors = @(); hashDrift = @(); seconds = 0 }
    if (-not $g.enabled) { $status.mode = 'disabled'; return $status }
    $t0 = Get-Date
    if (-not $Credential) { $Credential = Get-GpoCredential $g }
    $ctx = New-GpoContext -Server $g.server -Credential $Credential
    try {
        $cache = Read-GpoCache $g
        if ($cache -and $cache.sidNames) { foreach ($k in $cache.sidNames.Keys) { $ctx.sidNames[$k] = $cache.sidNames[$k] } }
        $fullDue = (-not $cache) -or $Full -or ($cache.meta.dc -ne $ctx.dc) -or ($cache.meta.invocationId -ne $ctx.invocationId) -or
            (-not $cache.meta.fullAt) -or (((Get-Date).ToUniversalTime() - ([datetime]$cache.meta.fullAt).ToUniversalTime()).TotalHours -ge $g.fullResyncHours)
        if ($fullDue) {
            $state = Get-GpoFullState $ctx
            # Same versionNumber but different file hashes = an out-of-band SYSVOL edit.
            if ($cache) {
                foreach ($k in $state.gpos.Keys) {
                    $a = $cache.gpos[$k]; $b = $state.gpos[$k]
                    if ($a -and $a.versionNumber -eq $b.versionNumber -and ((@($a.files | ForEach-Object { "$($_.path)=$($_.sha256)" }) -join ';') -ne (@($b.files | ForEach-Object { "$($_.path)=$($_.sha256)" }) -join ';'))) { $status.hashDrift += $b.name }
                }
            }
        } else { $state = Get-GpoIncrementalState $ctx $cache }
        $status.mode = $state.meta.mode
        $changes = @(Compare-GpoState $cache $state)
        $since = if ($cache -and $cache.meta.collectedAt) { ([datetime]$cache.meta.collectedAt).ToUniversalTime() } else { (Get-Date).ToUniversalTime().AddHours(-1) }
        if ($cache -and $changes.Count -and $g.readSecurityLog) {
            $who = Add-GpoAttribution -Ctx $ctx -Changes $changes -State $state -SinceUtc $since
            $status.eventsRead = $who.eventsRead; $status.whoErrors = @($who.errors)
        } elseif ($cache -and $changes.Count) {
            foreach ($c in $changes) { $c.by = $null; $c.at = $null }
        }
        # Remember the last change on each GPO for the web page.
        foreach ($c in $changes | Where-Object { $_.gpo -and $state.gpos.Contains($_.gpo) }) { $state.gpos[$c.gpo].lastChange = [ordered]@{ kind = $c.kind; by = $c.by; at = $c.at; dc = $c.dc } }
        foreach ($k in $state.gpos.Keys) { if (-not $state.gpos[$k].Contains('lastChange') -and $cache -and $cache.gpos[$k]) { $state.gpos[$k].lastChange = $cache.gpos[$k].lastChange } }
        $status.changes = @($changes | ForEach-Object { [ordered]@{ kind = $_.kind; name = $_.name; som = $_.som; by = $_.by; at = $_.at; dc = $_.dc; line = (Format-GpoChangeLine $_) } })
        if (-not $NoHistory -and ($changes.Count -or -not $cache -or $status.hashDrift.Count)) {
            try { $status.commit = Save-GpoSnapshot -State $state -Repo $g.historyPath -Changes $changes -Remote $g.historyRemote -Initial:(-not $cache) }
            catch { $status.historyError = $_.Exception.Message; Write-Warning "GPO history: $($_.Exception.Message)" }
        }
        try { Update-GpoCatalog $ctx $g } catch { Write-Warning "GPO explain catalog: $($_.Exception.Message)" }
        $state.sidNames = $ctx.sidNames
        Save-GpoCache $g $state
        $findings = Get-GpoFindings $state $status
        $status.seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
        Write-GpoWebData $state $g $status $findings
        $status
    } finally {
        Disconnect-GpoSysvol $ctx
        try { $ctx.conn.Dispose() } catch { }
    }
}
