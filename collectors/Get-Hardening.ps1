<#
  Hardening collector: runs the read-only hardening checks, works out what each remediation would change,
  and writes data\hardening.json for the Hardening page. Changes nothing.
  No WinRM: LDAP, SYSVOL over SMB, remote registry and sc.exe (445). The checks take about a minute, so by
  default they re-run only every config.hardening.refreshMinutes (15). -Force runs them now.
  From a machine outside the domain, set config.hardening.server (a DC) and config.hardening.credentialFile
  (made with: Get-Credential CONTOSO\Administrator | Export-Clixml <file>; DPAPI, readable only by that user on that machine).
#>
[CmdletBinding()]
param([switch]$Force)
. "$PSScriptRoot\Common.ps1"
$root = Get-Ad360Root
. (Join-Path $root 'hardening\HardeningChecks.ps1')
. (Join-Path $root 'hardening\HardeningActions.ps1')
$cfg = Get-Ad360Config
$refreshMin = if ($cfg.hardening -and $cfg.hardening.refreshMinutes) { [int]$cfg.hardening.refreshMinutes } else { 15 }
$probe = if ($cfg.hardening -and $null -ne $cfg.hardening.probeMembers) { [bool]$cfg.hardening.probeMembers } else { $true }
$days = if ($cfg.hardening -and $cfg.hardening.eventDays) { [int]$cfg.hardening.eventDays } else { 7 }

$existing = Join-Path (Get-Ad360DataDir) 'hardening.json'
if (-not $Force -and (Test-Path $existing) -and ((Get-Date) - (Get-Item $existing).LastWriteTime).TotalMinutes -lt $refreshMin) { return }

$cargs = @{}
if ($cfg.hardening -and $cfg.hardening.server) { $cargs.Server = [string]$cfg.hardening.server }
if ($cfg.hardening -and $cfg.hardening.credentialFile) { $cargs.Credential = Import-Clixml ([Environment]::ExpandEnvironmentVariables([string]$cfg.hardening.credentialFile)) }
$ctx = Get-AdhContext -ProbeMembers:$probe -EventDays $days @cargs
$items = foreach ($r in Invoke-AdhChecks -Context $ctx) {
    $plan = try { Get-AdhPlan -Result $r -Context $ctx } catch { [pscustomobject]@{ automated = $false; notes = @("Could not plan: $($_.Exception.Message)"); steps = @() } }
    $r | Add-Member -NotePropertyName plan -NotePropertyValue ([pscustomobject]@{
            automated = $plan.automated; impact = $plan.impact; reversible = $plan.reversible; breaks = $plan.breaks; requireTargets = $plan.requireTargets
            notes = @($plan.notes); skipped = @($plan.skipped); gpo = if ($plan.gpo) { [pscustomobject]@{ name = $plan.gpo.name; links = @($plan.gpo.links); machines = @($plan.gpo.machines) } } else { $null }
            steps = @($plan.steps | ForEach-Object { [pscustomobject]@{ kind = $_.kind; target = $_.target; change = $_.change; from = $_.from; to = $_.to } })
        }) -PassThru
}
$items = @($items)

# Last journal entries, newest first
$jdir = Join-Path (Get-Ad360DataDir) 'hardening-journal'
$journal = @()
if (Test-Path $jdir) {
    $journal = @(Get-ChildItem $jdir -Filter *.json | Sort-Object Name -Descending | Select-Object -First 25 | ForEach-Object {
            $j = Get-Content -Raw $_.FullName | ConvertFrom-Json
            [pscustomobject]@{ file = $_.Name; id = $j.id; action = $j.action; at = $j.at; by = $j.by; ok = $j.ok; steps = @($j.steps).Count; error = $j.error; rolledBack = $j.rolledBack }
        })
}

$failing = @($items | Where-Object { $_.status -eq 'fail' })
$warning = @($items | Where-Object { $_.status -eq 'warn' })
$findings = @()
if ($failing.Count) { $findings += New-Ad360Finding -Severity warn -Area 'Hardening' -Title "$($failing.Count) hardening item(s) not in place" -Detail (($failing | ForEach-Object title) -join '; ') }
if ($ctx.errors.Count) { $findings += New-Ad360Finding -Severity warn -Area 'Hardening' -Title 'Some hardening data could not be read' -Detail ($ctx.errors -join '; ') }

Write-Ad360Data -Name 'hardening' -Object ([pscustomobject]@{
        collectedAt = ConvertTo-Ad360Utc (Get-Date)
        checksVersion = $ctx.version
        eventDays = $days
        machinesChecked = @(@($ctx.dcFacts | Where-Object { -not $_.error } | ForEach-Object name) + @($ctx.memberFacts | ForEach-Object name))
        unreachable = @($ctx.unreachable)
        errors = @($ctx.errors)
        notes = @($ctx.notes)
        runAs = $ctx.runAs
        counts = [pscustomobject]@{ pass = @($items | Where-Object status -eq 'pass').Count; fail = $failing.Count; warn = $warning.Count; other = @($items | Where-Object { $_.status -notin 'pass', 'fail', 'warn' }).Count }
        items = $items
        journal = $journal
        findings = $findings
    })
Disconnect-AdhSmb
