<#
.SYNOPSIS
  Group Policy tracking: sync, precedence, point-in-time diff, per-setting history and RSoP. Read-only against AD.
.DESCRIPTION
  Uses the cache and history repo that the GPO collector keeps (data\gpo-cache, config gpo.historyPath).
  Nothing here changes AD or any GPO. No WinRM: LDAP (signed + sealed), SMB to SYSVOL, Remote Event Log RPC,
  and WMI over DCOM for -Rsop.
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1                                   # status: GPOs, last sync, recent changes
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -Sync                             # changes since the checkpoint (-Full for a full pull)
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -Sync -Server 192.0.2.10 -Credential (Get-Credential CONTOSO\Administrator)   # from outside the domain
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -Show -Gpo 'Default Domain Policy'
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -Precedence -Target 'OU=Servers,DC=contoso,DC=example'
  .\Invoke-Ad360Gpo.ps1 -Precedence -Target SYNC01 -Setting LmCompatibilityLevel
  .\Invoke-Ad360Gpo.ps1 -Precedence -Target adm-alex -Scope user -Loopback SYNC01
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -Diff -At '2026-12-01'                                     # every GPO, link and filter change since then
  .\Invoke-Ad360Gpo.ps1 -Diff -At '2026-12-01' -Target 'OU=Servers,DC=contoso,DC=example' # effective result then vs. now, per setting, with who/when
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -History -Gpo 'Default Domain Policy' -Setting MinimumPasswordLength
.EXAMPLE
  .\Invoke-Ad360Gpo.ps1 -Rsop -Computer SYNC01           # what the machine really applied vs. ad360's calculation
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Sync', Mandatory)][switch]$Sync,
    [Parameter(ParameterSetName = 'Sync')][switch]$Full,
    [Parameter(ParameterSetName = 'Show', Mandatory)][switch]$Show,
    [Parameter(ParameterSetName = 'Precedence', Mandatory)][switch]$Precedence,
    [Parameter(ParameterSetName = 'Diff', Mandatory)][switch]$Diff,
    [Parameter(ParameterSetName = 'History', Mandatory)][switch]$History,
    [Parameter(ParameterSetName = 'Rsop', Mandatory)][switch]$Rsop,
    [Parameter(ParameterSetName = 'Show', Mandatory)][Parameter(ParameterSetName = 'History', Mandatory)][string]$Gpo,
    [Parameter(ParameterSetName = 'Precedence', Mandatory)][Parameter(ParameterSetName = 'Diff')][string]$Target,
    [Parameter(ParameterSetName = 'Precedence')][Parameter(ParameterSetName = 'Diff')][Parameter(ParameterSetName = 'Rsop')][ValidateSet('computer', 'user')][string]$Scope = 'computer',
    [Parameter(ParameterSetName = 'Precedence')][Parameter(ParameterSetName = 'Diff')][string]$Site,
    [Parameter(ParameterSetName = 'Precedence')][string]$Loopback,
    [Parameter(ParameterSetName = 'Precedence')][Parameter(ParameterSetName = 'History')][Parameter(ParameterSetName = 'Show')][string]$Setting,
    [Parameter(ParameterSetName = 'Diff', Mandatory)][string]$At,
    [Parameter(ParameterSetName = 'Diff')][string]$To = 'HEAD',
    [Parameter(ParameterSetName = 'Rsop', Mandatory)][string]$Computer,
    [Parameter(ParameterSetName = 'Rsop')][string]$User,
    [string]$OutFile,
    # Run-time connection, for a machine outside the domain: a DC (name or IP) and a credential. They override config gpo.server / gpo.credentialFile.
    [string]$Server,
    [pscredential]$Credential
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Core') { Write-Warning 'Windows PowerShell 5.1 is the tested host for ad360.' }
. "$PSScriptRoot\collectors\Common.ps1"
. "$PSScriptRoot\gpo\GpoSync.ps1"

$g = Get-GpoConfig (Get-Ad360Config)
if ($Server) { $g.server = $Server }
function Get-RunCredential { if ($Credential) { $Credential } else { Get-GpoCredential $g } }
$ctx = $null
function Get-LiveContext { if (-not $script:ctx) { $script:ctx = New-GpoContext -Server $g.server -Credential (Get-RunCredential) }; $script:ctx }
function Get-CachedState {
    $s = Read-GpoCache $g
    if (-not $s) { throw 'No GPO cache yet. Run .\Invoke-Ad360Gpo.ps1 -Sync first (or start ad360).' }
    $h = @{}; foreach ($k in $s.gpos.Keys) { $h[$k] = $s.gpos[$k] }; $s.gpos = $h
    $w = @{}; foreach ($k in $s.wmiFilters.Keys) { $w[$k] = $s.wmiFilters[$k] }; $s.wmiFilters = $w
    $s
}
function Find-Gpo { param($State, [string]$NameOrGuid)
    $hit = @($State.gpos.Values | Where-Object { $_.guid -eq $NameOrGuid.ToUpperInvariant() -or $_.guid -eq "{$($NameOrGuid.Trim('{}').ToUpperInvariant())}" -or $_.name -eq $NameOrGuid })
    if (-not $hit.Count) { $hit = @($State.gpos.Values | Where-Object { $_.name -like "*$NameOrGuid*" }) }
    if ($hit.Count -ne 1) { throw "$(if ($hit.Count) { "'$NameOrGuid' matches $($hit.Count) GPOs: $(($hit | ForEach-Object { $_.name }) -join ', ')" } else { "No GPO matches '$NameOrGuid'" })" }
    $hit[0]
}
# A DN is used as-is. A user or computer name is looked up (live) for its DN and token, so security filtering is real.
function Resolve-Target { param([string]$Name)
    if ($Name -match '^(OU|DC|CN)=') { return [ordered]@{ dn = $Name; sids = $null } }
    $t = Get-GpoPrincipalToken (Get-LiveContext) $Name
    [ordered]@{ dn = $t.dn; sids = $t.sids; isComputer = $t.isComputer }
}
function Out-Result { param($Object)
    if ($OutFile) { Write-GpoYamlFile $OutFile $Object @("ad360 GPO output, $(Get-Date -Format 'yyyy-MM-dd HH:mm')"); Write-Host "Wrote $OutFile" }
    $Object
}
function Get-Explainer {
    $cat = Read-Ad360Data 'gpo-catalog'
    if (-not $cat) { return { param($s) $null } }
    $admx = ConvertTo-GpoHashtable $cat.admx
    $sec = ConvertTo-GpoHashtable $cat.security
    { param($s) Get-GpoSettingExplain $s $admx $sec }.GetNewClosure()
}

switch ($PSCmdlet.ParameterSetName) {
    'Sync' {
        $mutex = New-Object Threading.Mutex($false, 'Global\ad360-gpo-sync')
        if (-not $mutex.WaitOne([TimeSpan]::FromMinutes(5))) { throw 'Another GPO sync is running.' }
        try { $s = Invoke-GpoSync -Full:$Full -Server $g.server -Credential (Get-RunCredential) } finally { $mutex.ReleaseMutex(); $mutex.Dispose() }
        Write-Host ("{0} sync: {1} change(s) in {2}s{3}" -f $s.mode, @($s.changes).Count, $s.seconds, $(if ($s.commit) { "; history commit $($s.commit.Substring(0, 8))" } else { '' }))
        foreach ($c in $s.changes) { Write-Host "  $($c.line)" }
        if ($s.historyError) { Write-Warning "History: $($s.historyError)" }
        foreach ($e in $s.whoErrors) { Write-Warning "Who-changed: $e" }
        $s
    }
    'Status' {
        $s = Get-CachedState
        $commits = @()
        if (Test-Path -LiteralPath (Join-Path $g.historyPath '.git')) { $commits = @(Invoke-GpoGit $g.historyPath @('log', '-10', '--format=%h  %aI  %an  %s') -AllowFail) }
        [ordered]@{
            domain = $s.meta.dnsDomain; dc = $s.meta.dc; lastSync = $s.meta.collectedAt; lastFullPull = $s.meta.fullAt; usnCheckpoint = $s.meta.usn
            gpos = $s.gpos.Count; containers = @($s.soms).Count; wmiFilters = $s.wmiFilters.Count
            historyRepo = $g.historyPath; recentChanges = $commits
        }
    }
    'Show' {
        $s = Get-CachedState
        $x = Find-Gpo $s $Gpo
        $explain = Get-Explainer
        $h = ConvertTo-GpoHistoryGpo $x $s
        $h.settings = @($x.settings | Where-Object { -not $Setting -or $_.name -like "*$Setting*" -or $_.path -like "*$Setting*" } | ForEach-Object {
                $o = [ordered]@{} ; foreach ($k in $_.Keys) { $o[$k] = $_[$k] }
                $e = & $explain $_
                if ($e) { $o.policy = $e.displayName; $o.explain = $e.explain }
                $o
            })
        Out-Result $h
    }
    'Precedence' {
        $s = Get-CachedState
        $t = Resolve-Target $Target
        $lb = @{}
        if ($Loopback) { $c = Resolve-Target $Loopback; $lb = @{ LoopbackComputerDn = $c.dn; ComputerSids = $c.sids } }
        $r = Resolve-GpoPrecedence -State $s -TargetDn $t.dn -Scope $Scope -Site $Site -PrincipalSids $t.sids @lb
        if ($Setting) { $r.settings = @($r.settings | Where-Object { $_.name -like "*$Setting*" -or $_.path -like "*$Setting*" }) }
        Out-Result $r
    }
    'Diff' {
        if (-not (Test-Path -LiteralPath (Join-Path $g.historyPath '.git'))) { throw "No GPO history at $($g.historyPath) yet." }
        $from = Resolve-GpoHistoryCommit $g.historyPath $At
        $toSha = Resolve-GpoHistoryCommit $g.historyPath $To
        $old = Get-GpoStateAt $g.historyPath $from
        $new = Get-GpoStateAt $g.historyPath $toSha
        $out = [ordered]@{ from = $from; fromWhen = @(Invoke-GpoGit $g.historyPath @('show', '-s', '--format=%aI', $from))[0]; to = $toSha; toWhen = @(Invoke-GpoGit $g.historyPath @('show', '-s', '--format=%aI', $toSha))[0] }
        if ($Target) {
            $t = Resolve-Target $Target
            $a = Resolve-GpoPrecedence -State $old -TargetDn $t.dn -Scope $Scope -Site $Site -PrincipalSids $t.sids
            $b = Resolve-GpoPrecedence -State $new -TargetDn $t.dn -Scope $Scope -Site $Site -PrincipalSids $t.sids
            $cmp = Compare-GpoResolution $a $b
            # Who/when for each changed setting: the commits in the range that changed it in the GPO that wins now
            # (or won before, for a removed setting).
            foreach ($c in $cmp.settings) {
                $guids = @($c.newWinnerGpo, $c.oldWinnerGpo | Where-Object { $_ } | Select-Object -Unique)
                $c.history = @(foreach ($gu in $guids) { Get-GpoSettingHistory -Repo $g.historyPath -Guid $gu -Key $c.key -From $from -To $toSha | ForEach-Object { $_.gpo = $gu; $_ } })
            }
            if ($cmp.gposAdded.Count -or $cmp.gposRemoved.Count -or $cmp.orderChanged) { $cmp.linkHistory = Get-GpoLinkHistory $g.historyPath $from $toSha }
            $out.target = $t.dn; $out.scope = $Scope; $out.comparison = $cmp
        } else {
            $out.changes = @(Compare-GpoState $old $new)
            $out.commits = @(Invoke-GpoGit $g.historyPath @('log', '--reverse', '--format=%h  %aI  %an  %s', "$from..$toSha") -AllowFail)
        }
        Out-Result $out
    }
    'History' {
        $s = Get-CachedState
        $x = Find-Gpo $s $Gpo
        if ($Setting) {
            $keys = @($x.settings | Where-Object { $_.name -like "*$Setting*" -or $_.path -like "*$Setting*" } | ForEach-Object { Get-GpoSettingKey $_ })
            if (-not $keys.Count) { $keys = @($Setting.ToLowerInvariant()) }
            $r = foreach ($k in $keys) { [ordered]@{ key = $k; changes = @(Get-GpoSettingHistory -Repo $g.historyPath -Guid $x.guid -Key $k) } }
            Out-Result @($r)
        } else {
            Out-Result ([ordered]@{ gpo = $x.name; guid = $x.guid; commits = @(Invoke-GpoGit $g.historyPath @('log', '--format=%h  %aI  %an  %s', '--', "gpos/$($x.guid)") -AllowFail) })
        }
    }
    'Rsop' {
        $s = Get-CachedState
        $cred = Get-RunCredential
        $c = Resolve-Target $Computer
        $userSid = $null; $u = $null
        if ($User) { $u = Resolve-Target $User; $userSid = ($u.sids | Where-Object { $_ -match '^S-1-5-21-' } | Select-Object -First 1) }
        $host_ = ($c.dn -split ',')[0] -replace '^CN=', ''
        $real = Get-GpoRsop -ComputerName $host_ -Credential $cred -UserSid $(if ($Scope -eq 'user' -and $userSid) { $userSid } else { $null })
        $calc = if ($Scope -eq 'user' -and $u) { Resolve-GpoPrecedence -State $s -TargetDn $u.dn -Scope user -Site $real.site -PrincipalSids $u.sids -LoopbackComputerDn $c.dn -ComputerSids $c.sids }
        else { Resolve-GpoPrecedence -State $s -TargetDn $c.dn -Scope computer -Site $real.site -PrincipalSids $c.sids }
        Out-Result ([ordered]@{ rsop = $real; comparison = (Compare-GpoRsop $real $calc) })
    }
}
if ($ctx) { try { $ctx.conn.Dispose() } catch { } }
