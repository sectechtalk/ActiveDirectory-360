<#
.SYNOPSIS
  Runs every ad360 collector once and writes data\*.json plus data\summary.json. Read-only against AD and sync.
.EXAMPLE
  .\Invoke-Ad360Collect.ps1
#>
[CmdletBinding()]
param([string[]]$Only)

# The ADSync module only loads in Windows PowerShell 5.1; relaunch there if started from PowerShell 7.
if ($PSVersionTable.PSEdition -eq 'Core') {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Only) { $argList += @('-Only', ($Only -join ',')) }
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" @argList
    return
}
if ($Only) { $Only = @($Only | ForEach-Object { $_ -split ',' } | Where-Object { $_ }) }

. "$PSScriptRoot\collectors\Common.ps1"
$modules = @(
    @{ key = 'ad-layout';    name = 'AD layout';    script = 'Get-AdLayout.ps1' }
    @{ key = 'connect-sync'; name = 'Connect Sync'; script = 'Get-ConnectSync.ps1' }
    @{ key = 'cloud-sync';   name = 'Cloud Sync';   script = 'Get-CloudSync.ps1' }
    @{ key = 'overlap';      name = 'Scope overlap'; script = 'Get-SyncOverlap.ps1' }
    @{ key = 'sync-expected'; name = 'Expected sync'; script = 'Get-SyncExpected.ps1' }
    @{ key = 'hardening';    name = 'Hardening';    script = 'Get-Hardening.ps1' }
    @{ key = 'pqc';          name = 'PQC readiness'; script = 'Get-PqcReadiness.ps1' }
    @{ key = 'gpo';          name = 'Group Policy'; script = 'Get-GpoState.ps1' }
)
$status = @()
foreach ($m in $modules) {
    if ($Only -and $m.key -notin $Only) { continue }
    $t0 = Get-Date
    try {
        $null = & (Join-Path $PSScriptRoot "collectors\$($m.script)")
        $status += [pscustomobject]@{ key = $m.key; name = $m.name; ok = $true; error = $null; seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
    } catch {
        $status += [pscustomobject]@{ key = $m.key; name = $m.name; ok = $false; error = $_.Exception.Message; seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
        Write-Warning "$($m.name): $($_.Exception.Message)"
    }
}

# Merge findings from every module's latest data, worst first
$order = @{ bad = 0; warn = 1; info = 2; ok = 3 }
$all = @()
foreach ($m in $modules) {
    $d = Read-Ad360Data $m.key
    if ($d -and $d.findings) { $all += @($d.findings) }
}
foreach ($s in $status | Where-Object { -not $_.ok }) {
    $all += New-Ad360Finding -Severity warn -Area $s.name -Title "$($s.name) collector failed" -Detail $s.error
}
$all = @($all | Sort-Object @{ e = { $order[$_.severity] } }, area)

$prev = Read-Ad360Data 'summary'
$prevStatus = @{}
if ($prev) { foreach ($s in $prev.modules) { $prevStatus[$s.key] = $s } }
$merged = foreach ($m in $modules) {
    $s = $status | Where-Object key -eq $m.key
    if ($s) { $s } elseif ($prevStatus[$m.key]) { $prevStatus[$m.key] }
}

Write-Ad360Data -Name 'summary' -Object ([pscustomobject]@{
    collectedAt = ConvertTo-Ad360Utc (Get-Date)
    server = $env:COMPUTERNAME
    modules = @($merged)
    counts = [pscustomobject]@{
        bad = @($all | Where-Object severity -eq 'bad').Count
        warn = @($all | Where-Object severity -eq 'warn').Count
        info = @($all | Where-Object severity -eq 'info').Count
    }
    findings = $all
})
$status
