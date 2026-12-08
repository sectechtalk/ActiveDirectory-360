# The GPO history repo: one git commit per detected change, holding normalized YAML for every GPO, its settings,
# its links, WMI filters and delegation. A separate repo from ad360 (config gpo.historyPath / gpo.historyRemote).
#
# Layout of a snapshot:
#   README.md                     what this repo is (written once)
#   domain.yaml                   domain, DNs, NetBIOS name (stable fields only, so it doesn't change every run)
#   soms.yaml                     every site, the domain and every OU: Block Inheritance and links (order, enabled, enforced)
#   wmi-filters.yaml              WMI filters and their queries
#   gpos/<GUID>/gpo.yaml          name, description, status, version, WMI filter, owner, delegation (ACL), CSEs, files + hashes
#   gpos/<GUID>/settings.yaml     one entry per setting: scope, source, path, name, value, type (+ display)
# Commit author = the person who made the change (from event 5136) when known, else "ad360". Author date = when
# the change was made. The commit message lists every change and carries Changed-By / Changed-At trailers.

Set-StrictMode -Off

function Invoke-GpoGit {
    param([string]$Repo, [string[]]$Arguments, [switch]$AllowFail)
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & git -C $Repo @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    $text = @($out | ForEach-Object { "$_" })
    if ($code -ne 0 -and -not $AllowFail) { throw "git $($Arguments -join ' ') failed ($code): $($text -join ' ')" }
    $text   # unrolled, one line per item: callers use @(...)
}

function Test-GpoGit { [bool](Get-Command git -ErrorAction SilentlyContinue) }

function Initialize-GpoHistory {
    param([string]$Repo, [string]$Remote, [string]$Domain)
    if (-not (Test-GpoGit)) { throw 'git is not installed or not on PATH; the GPO history needs Git for Windows.' }
    if (-not (Test-Path -LiteralPath $Repo)) { New-Item -ItemType Directory -Path $Repo -Force | Out-Null }
    if (-not (Test-Path -LiteralPath (Join-Path $Repo '.git'))) {
        if ($Remote) {
            $parent = Split-Path -Parent $Repo
            $r = Invoke-GpoGit $parent @('clone', '--quiet', $Remote, (Split-Path -Leaf $Repo)) -AllowFail
            if (-not (Test-Path -LiteralPath (Join-Path $Repo '.git'))) { [void]@(Invoke-GpoGit $Repo @('init', '--quiet')); [void]@(Invoke-GpoGit $Repo @('remote', 'add', 'origin', $Remote)) }
        } else { [void]@(Invoke-GpoGit $Repo @('init', '--quiet')) }
        [void]@(Invoke-GpoGit $Repo @('symbolic-ref', 'HEAD', 'refs/heads/main') -AllowFail)
    }
    $readme = Join-Path $Repo 'README.md'
    if (-not (Test-Path -LiteralPath $readme)) {
        $t = @(
            "# GPO history for $Domain", '',
            'Written by ad360 (`gpo\` module). Every commit is one detected Group Policy change. Do not edit by hand.', '',
            '- `soms.yaml`: sites, domain and OUs with Block Inheritance and links',
            '- `wmi-filters.yaml`: WMI filters',
            '- `gpos/<GUID>/gpo.yaml`: GPO metadata, status, delegation, files',
            '- `gpos/<GUID>/settings.yaml`: one entry per setting (scope, source, path, name, value, type)', '',
            'Commit author is the person who made the change when the DC Security log (event 5136) shows it; author date is when it was made.',
            'Compare any two points in time with `Invoke-Ad360Gpo.ps1 -Diff -At <date or commit>`.'
        )
        [IO.File]::WriteAllText($readme, ($t -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
    }
}

# Fields of a GPO that go into gpo.yaml. Volatile ones (USN, replication metadata) stay out so a snapshot only
# changes when the GPO does.
function ConvertTo-GpoHistoryGpo {
    param($Gpo, $State)
    $wf = if ($Gpo.wmiFilter) { $State.wmiFilters[$Gpo.wmiFilter] } else { $null }
    [ordered]@{
        guid              = $Gpo.guid
        name              = $Gpo.name
        description       = $Gpo.description
        dn                = $Gpo.dn
        created           = $Gpo.created
        modified          = $Gpo.modified
        status            = if ($Gpo.computerEnabled -and $Gpo.userEnabled) { 'Enabled' } elseif ($Gpo.computerEnabled) { 'User settings disabled' } elseif ($Gpo.userEnabled) { 'Computer settings disabled' } else { 'All settings disabled' }
        computerEnabled   = [bool]$Gpo.computerEnabled
        userEnabled       = [bool]$Gpo.userEnabled
        versionNumber     = [int64]$Gpo.versionNumber
        version           = $Gpo.version
        sysvolVersion     = $Gpo.sysvolVersion
        wmiFilter         = if ($wf) { [ordered]@{ id = $wf.id; name = $wf.name } } elseif ($Gpo.wmiFilter) { [ordered]@{ id = $Gpo.wmiFilter; name = '(missing)' } } else { $null }
        owner             = $Gpo.owner
        delegation        = @($Gpo.acl | ForEach-Object { [ordered]@{ name = $_.name; sid = $_.sid; access = $_.access; permission = $_.permission; inherited = [bool]$_.inherited; applyGroupPolicy = [bool]$_.applyGroupPolicy; read = [bool]$_.read; edit = [bool]$_.edit; rights = $_.rights } })
        machineExtensions = @($Gpo.machineExtensions)
        userExtensions    = @($Gpo.userExtensions)
        links             = @(foreach ($s in $State.soms) { foreach ($l in @($s.links)) { if ($l.gpo -eq $Gpo.guid) { [ordered]@{ som = $s.dn; order = $l.order; enabled = [bool]$l.enabled; enforced = [bool]$l.enforced } } } })
        files             = @($Gpo.files)
    }
}

function Write-GpoSnapshot {
    param($State, [string]$Repo)
    $meta = $State.meta
    Write-GpoYamlFile (Join-Path $Repo 'domain.yaml') ([ordered]@{ domain = $meta.dnsDomain; netbios = $meta.netbios; domainDn = $meta.domainDn; configDn = $meta.configDn; schema = 1 }) @('ad360 GPO history: domain')
    $soms = @($State.soms | ForEach-Object {
            [ordered]@{ dn = $_.dn; type = $_.type; name = $_.name; blockInheritance = [bool]$_.blockInheritance
                links = @($_.links | ForEach-Object { $g = $State.gpos[$_.gpo]; [ordered]@{ gpo = $_.gpo; name = if ($g) { $g.name } else { '(missing GPO)' }; order = $_.order; enabled = [bool]$_.enabled; enforced = [bool]$_.enforced } })
            } })
    Write-GpoYamlFile (Join-Path $Repo 'soms.yaml') ([ordered]@{ soms = $soms }) @('Sites, domain and OUs: Block Inheritance and GPO links (order 1 = highest precedence)')
    $wf = @($State.wmiFilters.Keys | Sort-Object | ForEach-Object { $w = $State.wmiFilters[$_]; [ordered]@{ id = $w.id; name = $w.name; description = $w.description; queries = @($w.queries); author = $w.author; created = $w.created; changed = $w.changed; dn = $w.dn } })
    Write-GpoYamlFile (Join-Path $Repo 'wmi-filters.yaml') ([ordered]@{ wmiFilters = $wf }) @('WMI filters')
    $gdir = Join-Path $Repo 'gpos'
    if (-not (Test-Path -LiteralPath $gdir)) { New-Item -ItemType Directory -Path $gdir | Out-Null }
    foreach ($guid in $State.gpos.Keys) {
        $g = $State.gpos[$guid]
        $d = Join-Path $gdir $guid
        Write-GpoYamlFile (Join-Path $d 'gpo.yaml') (ConvertTo-GpoHistoryGpo $g $State) @("GPO: $($g.name)")
        $settings = @($g.settings | ForEach-Object { $s = [ordered]@{}; foreach ($k in 'scope', 'source', 'path', 'name', 'value', 'type', 'display', 'uid', 'changed') { if ($_.Contains($k) -and $null -ne $_[$k]) { $s[$k] = $_[$k] } }; $s })
        Write-GpoYamlFile (Join-Path $d 'settings.yaml') ([ordered]@{ gpo = $g.name; guid = $guid; settings = $settings }) @("Settings of GPO: $($g.name)")
    }
    foreach ($d in Get-ChildItem -LiteralPath $gdir -Directory) { if (-not $State.gpos.Contains($d.Name)) { Remove-Item -LiteralPath $d.FullName -Recurse -Force } }
}

function Format-GpoChangeLine {
    param($C)
    $who = if ($C.by) { " by $($C.by)" } else { '' }
    $when = if ($C.at) { " at $($C.at)" } else { '' }
    $dc = if ($C.dc) { " on $($C.dc)" } else { '' }
    switch ($C.kind) {
        'gpo-created' { "Created GPO '$($C.name)'$who$when$dc" }
        'gpo-deleted' { "Deleted GPO '$($C.name)'$who$when$dc" }
        'gpo-changed' {
            $bits = @()
            if (@($C.settings).Count) { $bits += "$(@($C.settings).Count) setting(s)" }
            $f = @($C.fields | Where-Object { $_ -ne 'version' }); if ($f.Count) { $bits += ($f -join ', ') }
            if (-not $bits.Count) { $bits += 'version only' }
            "Changed GPO '$($C.name)' ($($bits -join '; '); version $($C.versionBefore) -> $($C.versionAfter))$who$when$dc"
        }
        'links-changed' { "Links changed on $($C.som)$who$when$dc" }
        'wmi-filter-changed' { "WMI filter '$($C.name)' created or changed$who$when$dc" }
        'wmi-filter-deleted' { "WMI filter '$($C.name)' deleted$who$when$dc" }
        default { "$($C.kind)$who$when" }
    }
}

# Writes the snapshot and commits it if anything changed. Returns the commit hash, or $null when nothing changed.
function Save-GpoSnapshot {
    param($State, [string]$Repo, $Changes, [string]$Remote, [switch]$Initial)
    Initialize-GpoHistory -Repo $Repo -Remote $Remote -Domain $State.meta.dnsDomain
    Write-GpoSnapshot $State $Repo
    [void]@(Invoke-GpoGit $Repo @('add', '-A'))
    $staged = Invoke-GpoGit $Repo @('diff', '--cached', '--name-only') -AllowFail
    if (-not @($staged | Where-Object { $_ }).Count) { return $null }
    $people = @($Changes | Where-Object { $_.by } | ForEach-Object { $_.by } | Select-Object -Unique)
    $times = @($Changes | Where-Object { $_.at } | ForEach-Object { $_.at } | Sort-Object)
    $mail = "ad360@$($State.meta.dnsDomain)"
    $author = if ($people.Count -eq 1) { $u = ($people[0] -split '\\')[-1]; "$($people[0]) <$u@$($State.meta.dnsDomain)>" } else { "ad360 <$mail>" }
    $date = if ($times.Count) { $times[-1] } else { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $lines = @($Changes | ForEach-Object { Format-GpoChangeLine $_ })
    $subject = if ($Initial) { "Initial snapshot: $($State.gpos.Count) GPOs, $(@($State.soms).Count) containers" }
    elseif ($lines.Count -eq 1) { $lines[0] }
    elseif ($lines.Count) { "$($lines.Count) Group Policy changes$(if ($people.Count -eq 1) { " by $($people[0])" })" }
    else { 'Snapshot refresh (files changed without a tracked change)' }
    $body = @($subject, '')
    if ($lines.Count -gt 1 -or $Initial) { $body += $lines | ForEach-Object { "- $_" }; $body += '' }
    foreach ($c in $Changes | Where-Object { $_.kind -eq 'gpo-changed' -and @($_.settings).Count }) {
        $body += "$($c.name):"
        foreach ($s in @($c.settings | Select-Object -First 40)) {
            $body += switch ($s.change) { 'added' { "  + $($s.key) = $($s.new)" } 'removed' { "  - $($s.key) (was $($s.old))" } default { "  ~ $($s.key): $($s.old) -> $($s.new)" } }
        }
        if (@($c.settings).Count -gt 40) { $body += "  ... and $(@($c.settings).Count - 40) more" }
        $body += ''
    }
    $body += "Changed-By: $(if ($people.Count) { $people -join ', ' } else { 'unknown (no 5136 event found)' })"
    $body += "Changed-At: $date"
    $dcs = @($Changes | Where-Object { $_.dc } | ForEach-Object { $_.dc } | Select-Object -Unique)
    if ($dcs.Count) { $body += "Originating-DC: $($dcs -join ', ')" }
    $body += "Snapshot-DC: $($State.meta.dc)"
    $body += "Snapshot-USN: $($State.meta.usn)"
    $msg = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($msg, ($body -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
        [void]@(Invoke-GpoGit $Repo @('-c', 'user.name=ad360', '-c', "user.email=$mail", 'commit', '--quiet', '-F', $msg, "--author=$author", "--date=$date"))
    } finally { Remove-Item -LiteralPath $msg -Force -ErrorAction SilentlyContinue }
    $sha = @(Invoke-GpoGit $Repo @('rev-parse', 'HEAD'))[0]
    if ($Remote) {
        $r = Invoke-GpoGit $Repo @('push', '--quiet', 'origin', 'HEAD:main') -AllowFail
        if ($LASTEXITCODE -ne 0) { Write-Warning "GPO history push failed: $($r -join ' ')" }
    }
    $sha
}

# ---------------- reading the past ----------------
# A commit for a date ("2026-12-01", "2026-12-01 14:00") or a commit hash. The last commit at or before the time.
function Resolve-GpoHistoryCommit {
    param([string]$Repo, [string]$At)
    if ($At -match '^[0-9a-fA-F]{7,40}$') { return @(Invoke-GpoGit $Repo @('rev-parse', '--verify', "$At^{commit}"))[0] }
    $d = [datetime]::Parse($At, [Globalization.CultureInfo]::InvariantCulture)
    $iso = $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $sha = @(Invoke-GpoGit $Repo @('rev-list', '-1', "--before=$iso", 'HEAD') -AllowFail | Where-Object { $_ -match '^[0-9a-f]{40}$' })
    if (-not $sha.Count) { throw "The GPO history has no commit at or before $At." }
    $sha[0]
}

# Load a snapshot directory (a checkout of the history repo) back into a state the precedence engine understands.
function Read-GpoSnapshotDir {
    param([string]$Dir)
    $domain = Read-GpoYamlFile (Join-Path $Dir 'domain.yaml')
    $somsDoc = Read-GpoYamlFile (Join-Path $Dir 'soms.yaml')
    $wfDoc = Read-GpoYamlFile (Join-Path $Dir 'wmi-filters.yaml')
    $state = [ordered]@{ meta = [ordered]@{ dnsDomain = $domain.domain; netbios = $domain.netbios; domainDn = $domain.domainDn; configDn = $domain.configDn }; gpos = @{}; soms = @(); wmiFilters = @{} }
    foreach ($s in @($somsDoc.soms)) {
        if (-not $s) { continue }
        $state.soms += [ordered]@{ dn = $s.dn; type = $s.type; name = $s.name; blockInheritance = [bool]$s.blockInheritance; links = @($s.links | Where-Object { $_ } | ForEach-Object { [ordered]@{ gpo = $_.gpo; order = [int]$_.order; enabled = [bool]$_.enabled; enforced = [bool]$_.enforced } }) }
    }
    foreach ($w in @($wfDoc.wmiFilters)) { if ($w) { $state.wmiFilters[$w.id] = $w } }
    $gdir = Join-Path $Dir 'gpos'
    if (Test-Path -LiteralPath $gdir) {
        foreach ($d in Get-ChildItem -LiteralPath $gdir -Directory) {
            $g = Read-GpoYamlFile (Join-Path $d.FullName 'gpo.yaml')
            $s = Read-GpoYamlFile (Join-Path $d.FullName 'settings.yaml')
            if (-not $g) { continue }
            $state.gpos[$g.guid] = [ordered]@{
                guid = $g.guid; name = $g.name; description = $g.description; dn = $g.dn; versionNumber = $g.versionNumber
                computerEnabled = [bool]$g.computerEnabled; userEnabled = [bool]$g.userEnabled
                wmiFilter = if ($g.wmiFilter) { $g.wmiFilter.id } else { $null }
                acl = @($g.delegation | Where-Object { $_ }); owner = $g.owner
                settings = @($s.settings | Where-Object { $_ })
            }
        }
    }
    $state
}

# Check out a commit into a temporary worktree, load it, remove the worktree.
function Get-GpoStateAt {
    param([string]$Repo, [string]$Commit)
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("ad360-gpo-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void]@(Invoke-GpoGit $Repo @('worktree', 'add', '--detach', '--quiet', $tmp, $Commit))
    try { Read-GpoSnapshotDir $tmp }
    finally {
        [void]@(Invoke-GpoGit $Repo @('worktree', 'remove', '--force', $tmp) -AllowFail)
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# The commits (oldest first) between two points that changed one setting of one GPO, with who/when/old/new.
function Get-GpoSettingHistory {
    param([string]$Repo, [string]$Guid, [string]$Key, [string]$From, [string]$To = 'HEAD', [int]$Max = 100)
    $file = "gpos/$Guid/settings.yaml"
    $range = if ($From) { "$From..$To" } else { $To }
    $log = @(Invoke-GpoGit $Repo @('log', '--reverse', "--max-count=$Max", '--format=%H|%an|%aI|%s', $range, '--', $file) -AllowFail | Where-Object { $_ -match '^[0-9a-f]{40}\|' })
    $prev = $null
    if ($From) {
        $t = Invoke-GpoGit $Repo @('show', "$($From):$file") -AllowFail
        if ($LASTEXITCODE -eq 0) { $doc = ConvertFrom-GpoYaml ($t -join "`n"); $hit = @($doc.settings) | Where-Object { $_ -and (Get-GpoSettingKey $_) -eq $Key } | Select-Object -First 1; $prev = if ($hit) { $hit.value } else { $null } }
    }
    $out = @()
    foreach ($line in $log) {
        $sha, $who, $when, $subject = $line -split '\|', 4
        $t = Invoke-GpoGit $Repo @('show', "$($sha):$file") -AllowFail
        $val = $null
        if ($LASTEXITCODE -eq 0) { $doc = ConvertFrom-GpoYaml ($t -join "`n"); $hit = @($doc.settings) | Where-Object { $_ -and (Get-GpoSettingKey $_) -eq $Key } | Select-Object -First 1; if ($hit) { $val = $hit.value } }
        if ("$val" -ne "$prev") { $out += [ordered]@{ commit = $sha; by = $who; at = $when; subject = $subject; old = $prev; new = $val } }
        $prev = $val
    }
    $out   # unrolled: callers use @(...)
}

# Commits between two points that touched links (soms.yaml), with who/when.
function Get-GpoLinkHistory {
    param([string]$Repo, [string]$From, [string]$To = 'HEAD')
    $range = if ($From) { "$From..$To" } else { $To }
    , @(Invoke-GpoGit $Repo @('log', '--reverse', '--format=%H|%an|%aI|%s', $range, '--', 'soms.yaml') -AllowFail | Where-Object { $_ -match '^[0-9a-f]{40}\|' } | ForEach-Object { $sha, $who, $when, $subject = $_ -split '\|', 4; [ordered]@{ commit = $sha; by = $who; at = $when; subject = $subject } })
}
