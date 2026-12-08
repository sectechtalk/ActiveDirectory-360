<#
  Group Policy collector: keeps data\gpo.json, data\gpo-effective.json and the GPO history repo up to date.
  The first run does one full pull (LDAP + SYSVOL); later runs ask the DC only for what changed since the saved
  USN checkpoint, so a run with no changes is one small LDAP query. Read-only against AD.
  When the change-notification watcher (gpo\Watch-GpoChanges.ps1, started by Start-Ad360.ps1) is running, the
  watcher does the syncs as changes arrive and this collector only runs every gpo.safetyPollMinutes as a safety net.
  -Full forces a full pull.
#>
[CmdletBinding()]
param([switch]$Full)
. "$PSScriptRoot\Common.ps1"
. (Join-Path (Get-Ad360Root) 'gpo\GpoSync.ps1')

$g = Get-GpoConfig (Get-Ad360Config)
if (-not $g.enabled) { return }
if (-not (Test-Path -LiteralPath $g.cacheDir)) { New-Item -ItemType Directory -Path $g.cacheDir -Force | Out-Null }
$beat = Join-Path $g.cacheDir 'watcher.heartbeat'
$last = Join-Path $g.cacheDir 'last-sync'
if (-not $Full -and (Test-Path -LiteralPath $beat) -and ((Get-Date) - (Get-Item -LiteralPath $beat).LastWriteTime).TotalMinutes -lt 2 -and
    (Test-Path -LiteralPath $last) -and ((Get-Date) - (Get-Item -LiteralPath $last).LastWriteTime).TotalMinutes -lt $g.safetyPollMinutes) { return }

# One sync at a time across the collector and the watcher.
$mutex = New-Object Threading.Mutex($false, 'Global\ad360-gpo-sync')
$owned = $false
try {
    try { $owned = $mutex.WaitOne([TimeSpan]::FromMinutes(5)) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) { Write-Warning 'Another GPO sync is still running; skipped.'; return }
    $s = Invoke-GpoSync -Full:$Full
    [IO.File]::WriteAllText($last, (Get-Date).ToUniversalTime().ToString('o'))
    $s
} finally { if ($owned) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
