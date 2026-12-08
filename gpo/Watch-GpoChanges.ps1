<#
  GPO change watcher. Registers LDAP change notifications on the domain and Configuration partitions, so the DC
  pushes changes to ad360 instead of ad360 polling. When a relevant object changes (a GPO, an OU or the domain's
  gPLink/gPOptions, a site, a WMI filter), it waits for gpo.debounceSeconds of quiet (one GPMC edit is several
  writes) and runs one incremental sync: re-read only what changed, attribute it, commit it to the history repo.
  Start-Ad360.ps1 runs this in its own runspace when config gpo.watch is true. It can also run on its own:
    .\gpo\Watch-GpoChanges.ps1
  No WinRM. Signed and sealed LDAP on port 389.
#>
[CmdletBinding()]
param([int]$MaxMinutes = 0)
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'collectors\Common.ps1')
. (Join-Path $PSScriptRoot 'GpoSync.ps1')

$g = Get-GpoConfig (Get-Ad360Config)
if (-not $g.enabled -or -not $g.watch) { return }
if (-not (Test-Path -LiteralPath $g.cacheDir)) { New-Item -ItemType Directory -Path $g.cacheDir -Force | Out-Null }
$beat = Join-Path $g.cacheDir 'watcher.heartbeat'
$last = Join-Path $g.cacheDir 'last-sync'
$log = Join-Path $g.cacheDir 'watcher.log'
function Write-WatchLog { param([string]$Text) $line = "{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $Text; Add-Content -LiteralPath $log -Value $line; Write-Verbose $line }

function Invoke-WatchSync {
    $mutex = New-Object Threading.Mutex($false, 'Global\ad360-gpo-sync')
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne([TimeSpan]::FromMinutes(5)) } catch [Threading.AbandonedMutexException] { $owned = $true }
        if (-not $owned) { Write-WatchLog 'Sync skipped: another sync is running'; return }
        $s = Invoke-GpoSync
        [IO.File]::WriteAllText($last, (Get-Date).ToUniversalTime().ToString('o'))
        Write-WatchLog ("Sync {0}: {1} change(s){2} in {3}s" -f $s.mode, @($s.changes).Count, $(if ($s.commit) { ", commit $($s.commit.Substring(0, 8))" } else { '' }), $s.seconds)
        foreach ($c in $s.changes) { Write-WatchLog "  $($c.line)" }
    } catch { Write-WatchLog "Sync failed: $($_.Exception.Message)" }
    finally { if ($owned) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}

$started = Get-Date
$backoff = 5
while ($true) {
    if ($MaxMinutes -and ((Get-Date) - $started).TotalMinutes -ge $MaxMinutes) { break }
    $ctx = $null; $notes = @()
    try {
        $ctx = New-GpoContext -Server $g.server -Credential (Get-GpoCredential $g)
        $notes = @(
            (Start-GpoNotification -Ctx $ctx -BaseDn $ctx.domainDn),
            (Start-GpoNotification -Ctx $ctx -BaseDn $ctx.configDn)
        )
        Write-WatchLog "Watching $($ctx.domainDn) and $($ctx.configDn) on $($ctx.dc)"
        $backoff = 5
        Invoke-WatchSync                      # catch up on anything missed while not watching
        $dirtyAt = $null
        $lastBeat = [datetime]::MinValue
        while ($true) {
            if ($MaxMinutes -and ((Get-Date) - $started).TotalMinutes -ge $MaxMinutes) { break }
            for ($i = 0; $i -lt $notes.Count; $i++) {
                foreach ($h in (Read-GpoNotification $notes[$i])) { if (Test-GpoRelevantChange $h) { $dirtyAt = Get-Date; Write-WatchLog "Change: $($h.dn)" } }
                if ($notes[$i].async.IsCompleted) {
                    # The notification request ended (its time limit, or the DC dropped it): register it again and catch up.
                    try { [void]$notes[$i].conn.EndSendRequest($notes[$i].async) } catch { }
                    $base = $notes[$i].base
                    Stop-GpoNotification $notes[$i]
                    $notes[$i] = Start-GpoNotification -Ctx $ctx -BaseDn $base
                    $dirtyAt = Get-Date
                }
            }
            if ($dirtyAt -and ((Get-Date) - $dirtyAt).TotalSeconds -ge $g.debounceSeconds) { $dirtyAt = $null; Invoke-WatchSync }
            if (((Get-Date) - $lastBeat).TotalSeconds -ge 30) { [IO.File]::WriteAllText($beat, (Get-Date).ToUniversalTime().ToString('o')); $lastBeat = Get-Date }
            Start-Sleep -Milliseconds 1000
        }
    } catch {
        Write-WatchLog "Watcher error: $($_.Exception.Message); retrying in $backoff s"
        Start-Sleep -Seconds $backoff
        $backoff = [math]::Min($backoff * 2, 300)
    } finally {
        foreach ($n in $notes) { Stop-GpoNotification $n }
        if ($ctx) { try { $ctx.conn.Dispose() } catch { } }
    }
}
