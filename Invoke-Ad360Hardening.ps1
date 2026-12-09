<#
.SYNOPSIS
  Preview, apply or roll back AD hardening items, one item at a time. Read-only unless you add -Apply or -Rollback.

.DESCRIPTION
  Each item comes from hardening\HardeningChecks.ps1 (the same checks HeatMap 360 runs). Without -Apply/-Rollback
  this only shows the current state, the target, what would change, the impact and the readiness evidence.

  -Apply asks for confirmation (once per item), refuses items whose readiness is "blocked" unless you add
  -Force, writes a journal to data\hardening-journal\ with the previous value of everything it changes, then
  re-checks the item. -Rollback reverses the most recent apply of an item from that journal.

  No PowerShell remoting (WinRM) is used. It reads and writes AD over LDAP (ActiveDirectory module), edits
  GPO files in SYSVOL on the PDC over SMB, and reads machines over remote registry and sc.exe (port 445).
  It can run on a domain-joined machine as a Domain Admin, or on a machine outside the domain with
  -Server <DC> -Credential <CONTOSO\admin>. It needs the RSAT ActiveDirectory module either way.

  GPO changes reach DCs within about 5 minutes and other machines within 90-120 minutes. To apply them
  sooner, run 'gpupdate /target:computer' on the machine itself.

.EXAMPLE
  .\Invoke-Ad360Hardening.ps1                      # list every item with its status
.EXAMPLE
  .\Invoke-Ad360Hardening.ps1 -Id ldap-signing     # preview one item (no changes)
.EXAMPLE
  .\Invoke-Ad360Hardening.ps1 -Id spooler-dc -Apply
.EXAMPLE
  .\Invoke-Ad360Hardening.ps1 -Id protected-users -Apply -Targets adm-alex
.EXAMPLE
  .\Invoke-Ad360Hardening.ps1 -Id spooler-dc -Rollback
.EXAMPLE
  .\Invoke-Ad360Hardening.ps1 -Server dc01.contoso.example -Credential (Get-Credential CONTOSO\Administrator)   # from a non-domain machine
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string[]]$Id,
    [switch]$Apply,
    [switch]$Rollback,
    [string[]]$Targets,
    [switch]$Force,
    [string]$Server,
    [pscredential]$Credential
)
$ErrorActionPreference = 'Stop'
# -WhatIf must not leak into the read-only helpers (ForEach-Object, Set-Content...). It only gates the changes below.
$dryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false
. "$PSScriptRoot\collectors\Common.ps1"
. "$PSScriptRoot\hardening\HardeningChecks.ps1"
. "$PSScriptRoot\hardening\HardeningActions.ps1"
if ($Apply -and $Rollback) { throw 'Use -Apply or -Rollback, not both.' }
if (($Apply -or $Rollback) -and -not $Id) { throw 'Name the item(s) with -Id. Run without parameters to list them.' }
$known = @(Get-AdhCheckDefinitions | ForEach-Object id)
foreach ($i in $Id) { if ($i -notin $known) { throw "Unknown item '$i'. Known: $($known -join ', ')" } }

$cfg = Get-Ad360Config
$probe = if ($cfg.hardening -and $null -ne $cfg.hardening.probeMembers) { [bool]$cfg.hardening.probeMembers } else { $true }
$jdir = Join-Path (Get-Ad360DataDir) 'hardening-journal'
if (-not (Test-Path $jdir)) { New-Item -ItemType Directory -Path $jdir | Out-Null }
$who = "$env:USERDOMAIN\$env:USERNAME"

function Write-Journal($obj) {
    $name = '{0:yyyyMMdd-HHmmss}-{1}-{2}.json' -f (Get-Date), $obj.id, $obj.action
    [IO.File]::WriteAllText((Join-Path $jdir $name), ($obj | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding $false))
    $name
}
function Show-Item($r, $plan) {
    $color = @{ pass = 'Green'; fail = 'Red'; warn = 'Yellow' }[$r.status]; if (-not $color) { $color = 'Gray' }
    Write-Host ''
    Write-Host ("[{0}] {1}  ({2})" -f $r.status.ToUpper(), $r.title, $r.id) -ForegroundColor $color
    Write-Host "  Why:       $($r.why)"
    Write-Host "  Current:   $($r.current)"
    Write-Host "  Target:    $($r.target)"
    foreach ($m in $r.machines) { Write-Host ("    {0,-12} {1}{2}" -f $m.name, $m.value, $(if ($m.ok) { '' } else { '   <- not compliant' })) }
    foreach ($o in $r.objects) { Write-Host "    $($o.name): $($o.detail)$(if ($o.note) { "  [$($o.note)]" })" }
    foreach ($e in $r.evidence) { Write-Host "    evidence: $e" -ForegroundColor DarkGray }
    Write-Host ("  Readiness: {0} - {1}" -f $r.readiness, $r.readinessWhy) -ForegroundColor $(if ($r.readiness -eq 'blocked') { 'Red' } elseif ($r.readiness -eq 'check') { 'Yellow' } else { 'Gray' })
    if (-not $plan.automated) { Write-Host "  Automation: none. $($plan.notes -join ' ')"; return }
    Write-Host "  Impact:    $($plan.impact). Reversible: $($plan.reversible)."
    Write-Host "  May break: $($plan.breaks)"
    if ($plan.steps.Count) { Write-Host '  Changes:'; foreach ($s in $plan.steps) { Write-Host "    - $($s.target): $($s.change)  [$($s.from)] -> [$($s.to)]" -ForegroundColor Cyan } }
    foreach ($s in $plan.skipped) { Write-Host "    skipped: $s" -ForegroundColor DarkYellow }
    foreach ($n in $plan.notes) { Write-Host "  Note: $n" -ForegroundColor DarkGray }
}

Write-Host 'Reading the current state (read-only)...' -ForegroundColor DarkGray
$cargs = @{}; if ($Server) { $cargs.Server = $Server } elseif ($cfg.hardening -and $cfg.hardening.server) { $cargs.Server = [string]$cfg.hardening.server }
if ($Credential) { $cargs.Credential = $Credential }
$ctx = Get-AdhContext -ProbeMembers:$probe @cargs
foreach ($n in $ctx.notes) { Write-Host "Note: $n" -ForegroundColor DarkGray }
foreach ($e in $ctx.errors) { Write-Warning $e }
$results = @(Invoke-AdhChecks -Context $ctx -Id $Id)

if (-not $Id) {
    $results | Select-Object @{ n = 'Status'; e = { $_.status } }, @{ n = 'Id'; e = { $_.id } }, @{ n = 'Item'; e = { $_.title } }, @{ n = 'Ready'; e = { $_.readiness } }, @{ n = 'Impact'; e = { (Get-AdhActionMeta $_.id).impact } } | Format-Table -AutoSize
    Write-Host 'Preview one item with -Id <id>. Nothing has been changed.'
    return
}

$changed = $false
foreach ($r in $results) {
    $plan = Get-AdhPlan -Result $r -Context $ctx -Targets $Targets

    if ($Rollback) {
        $last = Get-ChildItem $jdir -Filter "*-$($r.id)-apply.json" | Sort-Object Name -Descending | Select-Object -First 1
        if (-not $last) { Write-Host "$($r.id): no apply journal found, nothing to roll back." -ForegroundColor Yellow; continue }
        $j = Get-Content -Raw $last.FullName | ConvertFrom-Json
        if ($j.rolledBack) { Write-Host "$($r.id): the last apply ($($last.Name)) was already rolled back on $($j.rolledBack)." -ForegroundColor Yellow; continue }
        $done = @($j.steps | Where-Object ok)
        Write-Host "`nRoll back $($r.id) applied $($j.at) by $($j.by): $($done.Count) change(s)" -ForegroundColor Cyan
        foreach ($s in $done) { Write-Host "  - $($s.target): $($s.change)" }
        if ($dryRun) { Write-Host "What if: would roll back $($done.Count) change(s) for $($r.id). Nothing changed." -ForegroundColor Yellow; continue }
        if (-not $PSCmdlet.ShouldProcess("$($r.id) ($($done.Count) changes)", 'Roll back hardening')) { continue }
        $msgs = @(); $ok = $true
        [array]::Reverse($done)
        foreach ($s in $done) {
            try { $msgs += if ($s.kind -eq 'gpo-unit') { Undo-AdhGpo -Undo $s.undo -Context $ctx } else { Undo-AdhStep -Step $s -Context $ctx } }
            catch { $ok = $false; $msgs += "FAILED $($s.target): $($_.Exception.Message)" }
        }
        $msgs | ForEach-Object { Write-Host "  $_" }
        $j | Add-Member -NotePropertyName rolledBack -NotePropertyValue (ConvertTo-Ad360Utc (Get-Date)) -Force
        [IO.File]::WriteAllText($last.FullName, ($j | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding $false))
        $f = Write-Journal ([pscustomobject]@{ id = $r.id; action = 'rollback'; of = $last.Name; at = ConvertTo-Ad360Utc (Get-Date); by = $who; ok = $ok; messages = $msgs; steps = @() })
        Write-Host "Journal: data\hardening-journal\$f"
        $changed = $true
        continue
    }

    Show-Item $r $plan
    if (-not $Apply) { continue }
    if (-not $plan.automated) { Write-Host "$($r.id): no automation for this item." -ForegroundColor Yellow; continue }
    if (-not $plan.steps.Count) { Write-Host "$($r.id): nothing to change." -ForegroundColor Green; continue }
    if ($r.readiness -eq 'blocked' -and -not $Force) { Write-Host "$($r.id): readiness is BLOCKED ($($r.readinessWhy)) Fix that first, or re-run with -Force if you accept the breakage." -ForegroundColor Red; continue }
    if ($dryRun) { Write-Host "What if: would apply the $($plan.steps.Count) change(s) above for $($r.id). Nothing changed." -ForegroundColor Yellow; continue }
    if (-not $PSCmdlet.ShouldProcess("$($r.id): $($plan.steps.Count) change(s), impact $($plan.impact), reversible $($plan.reversible)", 'Apply hardening')) { continue }

    $journal = [ordered]@{ id = $r.id; title = $r.title; action = 'apply'; at = ConvertTo-Ad360Utc (Get-Date); by = $who; targets = $Targets; forced = [bool]$Force; before = $r.current; ok = $true; error = $null; steps = @() }
    # Object/schema steps first (LAPS needs schema + permissions before its policy), then the GPO as one unit.
    foreach ($s in @($plan.steps | Where-Object kind -ne 'gpo')) {
        try { $u = Invoke-AdhStep -Step $s -Context $ctx; $journal.steps += [ordered]@{ kind = $s.kind; target = $s.target; change = $s.change; from = $s.from; to = $s.to; ok = $true; undo = $u }; Write-Host "  done: $($s.target): $($s.change)" -ForegroundColor Green }
        catch { $journal.ok = $false; $journal.error = "$($s.target): $($_.Exception.Message)"; $journal.steps += [ordered]@{ kind = $s.kind; target = $s.target; change = $s.change; ok = $false; error = $_.Exception.Message }; Write-Host "  FAILED: $($journal.error)" -ForegroundColor Red; break }
    }
    if ($journal.ok -and $plan.gpo) {
        try { $u = Invoke-AdhGpoApply -Plan $plan -Context $ctx; $journal.steps += [ordered]@{ kind = 'gpo-unit'; target = "GPO '$($plan.gpo.name)'"; change = "settings + links ($($plan.gpo.links -join '; '))"; ok = $true; undo = $u }; Write-Host "  done: GPO '$($plan.gpo.name)' set and linked." -ForegroundColor Green }
        catch { $journal.ok = $false; $journal.error = "GPO: $($_.Exception.Message)"; Write-Host "  FAILED: $($journal.error)" -ForegroundColor Red }
    }
    $f = Write-Journal ([pscustomobject]$journal)
    Write-Host "Journal: data\hardening-journal\$f  (roll back with: .\Invoke-Ad360Hardening.ps1 -Id $($r.id) -Rollback)"
    if (-not $journal.ok) { Write-Host 'Some steps failed. The journal holds what was done, so -Rollback undoes exactly those.' -ForegroundColor Yellow }
    $changed = $true

    $after = Invoke-AdhChecks -Context (Get-AdhContext -ProbeMembers:$probe @cargs) -Id $r.id
    Write-Host "Re-check: $($after.status.ToUpper()) - $($after.current)$(if ($plan.gpo -and $after.status -ne 'pass') { ' (GPO settings land at the next policy refresh, or run gpupdate /target:computer on the machine)' })"
}

Disconnect-AdhSmb
if ($changed) { try { & "$PSScriptRoot\collectors\Get-Hardening.ps1" -Force } catch { Write-Warning "Could not refresh the Hardening page data: $($_.Exception.Message)" } }
