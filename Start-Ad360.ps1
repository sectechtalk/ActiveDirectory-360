<#
.SYNOPSIS
  Starts the ad360 dashboard on http://localhost:<port>/ and re-runs the read-only collectors on a timer.
.PARAMETER SignIn
  Sign in to Microsoft Graph interactively (delegated, read-only scopes) so the Cloud Sync job status,
  quarantine and scope can be read. Needs a Hybrid Identity Administrator (or Global Reader + sync read) account.
.PARAMETER NoBrowser
  Don't open the dashboard in the default browser.
.EXAMPLE
  .\Start-Ad360.ps1 -SignIn
#>
[CmdletBinding()]
param([int]$Port, [switch]$SignIn, [switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
# The ADSync module only loads in Windows PowerShell 5.1; relaunch there if started from PowerShell 7.
if ($PSVersionTable.PSEdition -eq 'Core') {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Port) { $argList += @('-Port', $Port) }; if ($SignIn) { $argList += '-SignIn' }; if ($NoBrowser) { $argList += '-NoBrowser' }
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" @argList
    return
}
. "$PSScriptRoot\collectors\Common.ps1"
$cfg = Get-Ad360Config
if (-not $Port) { $Port = [int]$cfg.port }
$refresh = [int]$cfg.refreshSeconds
$webRoot = Join-Path $PSScriptRoot 'web'
$dataDir = Get-Ad360DataDir

$graphScopes = @('Synchronization.Read.All', 'Application.Read.All', 'Organization.Read.All', 'AuditLog.Read.All', 'User.Read.All', 'Group.Read.All')
if ($SignIn) {
    Import-Module Microsoft.Graph.Authentication
    Write-Host "Signing in to Microsoft Graph (tenant $($cfg.tenantId)) with read-only scopes: $($graphScopes -join ', ')"
    Connect-MgGraph -TenantId $cfg.tenantId -Scopes $graphScopes -NoWelcome
    Write-Host "Signed in as $((Get-MgContext).Account)"
}

# Collectors run in a second runspace of this same process, so they share the Graph sign-in and never block the web server.
$collect = @{ ps = $null; handle = $null; lastStart = $null; lastEnd = $null; next = Get-Date }
function Start-Collection {
    if ($collect.ps) { return $false }
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    # Pass a fresh Graph token from this runspace's sign-in; the SDK refreshes it silently.
    if ($cfg.cloudSync.graphMode -eq 'delegated') {
        try {
            $mg = Get-MgContext -ErrorAction Stop
            if ($mg) {
                $resp = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id' -OutputType HttpResponseMessage -ErrorAction Stop
                $rs.SessionStateProxy.SetVariable('Ad360GraphToken', $resp.RequestMessage.Headers.Authorization.Parameter)
                $rs.SessionStateProxy.SetVariable('Ad360GraphAccount', "$($mg.Account)")
                $resp.Dispose()
            }
        } catch { Write-Warning "Graph token refresh failed: $($_.Exception.Message)" }
    }
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript("Set-Location '$PSScriptRoot'; & '$PSScriptRoot\Invoke-Ad360Collect.ps1' 3>`$null")
    $collect.ps = $ps
    $collect.handle = $ps.BeginInvoke()
    $collect.lastStart = Get-Date
    $true
}
function Update-Collection {
    if ($collect.ps -and $collect.handle.IsCompleted) {
        try { [void]$collect.ps.EndInvoke($collect.handle) } catch { Write-Warning "Collection failed: $($_.Exception.Message)" }
        foreach ($e in $collect.ps.Streams.Error) { Write-Warning "$e" }
        $collect.ps.Runspace.Dispose(); $collect.ps.Dispose(); $collect.ps = $null; $collect.handle = $null
        $collect.lastEnd = Get-Date
        $collect.next = (Get-Date).AddSeconds($refresh)
        Write-Host ("[{0:HH:mm:ss}] Collection finished in {1:N1}s" -f (Get-Date), ($collect.lastEnd - $collect.lastStart).TotalSeconds)
    }
    if (-not $collect.ps -and (Get-Date) -ge $collect.next) { [void](Start-Collection) }
}

$mime = @{ '.html' = 'text/html; charset=utf-8'; '.js' = 'application/javascript; charset=utf-8'; '.css' = 'text/css; charset=utf-8'; '.json' = 'application/json; charset=utf-8'; '.svg' = 'image/svg+xml'; '.ico' = 'image/x-icon' }
function Send-Response($ctx, [int]$code, [string]$type, [byte[]]$bytes) {
    $r = $ctx.Response
    $r.StatusCode = $code; $r.ContentType = $type
    $r.Headers['Cache-Control'] = 'no-store'
    $r.Headers['X-Content-Type-Options'] = 'nosniff'
    $r.ContentLength64 = $bytes.Length
    $r.OutputStream.Write($bytes, 0, $bytes.Length)
    $r.OutputStream.Close()
}
function Send-Json($ctx, $obj, [int]$code = 200) { Send-Response $ctx $code $mime['.json'] ([Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Depth 6 -Compress))) }
function Send-File($ctx, [string]$path) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $ext = [IO.Path]::GetExtension($path).ToLowerInvariant()
        $type = if ($mime[$ext]) { $mime[$ext] } else { 'application/octet-stream' }
        Send-Response $ctx 200 $type ([IO.File]::ReadAllBytes($path))
    } else { Send-Response $ctx 404 'text/plain' ([Text.Encoding]::UTF8.GetBytes('Not found')) }
}

$listener = New-Object Net.HttpListener
# config.json "listen": "localhost" (default) or "network". Network mode also needs an inbound firewall rule for the port.
$remote = "$($cfg.listen)" -eq 'network'
$allowedHosts = @('localhost', '127.0.0.1')
$allowedGroups = @($cfg.allowedGroups | Where-Object { $_ })
if ($remote) {
    if (-not $allowedGroups.Count) { $allowedGroups = @('BUILTIN\Administrators') }
    $fqdn = [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' } | ForEach-Object { $_.IPAddress })
    $allowedHosts += @($env:COMPUTERNAME.ToLowerInvariant(), $fqdn.ToLowerInvariant()) + $ips
    $listener.AuthenticationSchemes = [Net.AuthenticationSchemes]::IntegratedWindowsAuthentication
    $prefix = "http://+:$Port/"
} else {
    $prefix = "http://localhost:$Port/"
}
$listener.Prefixes.Add($prefix)
$listener.Start()
if ($remote) {
    Write-Host "ad360 is running on the network (Windows sign-in, allowed: $($allowedGroups -join ', '))"
    $allowedHosts | Where-Object { $_ -ne '127.0.0.1' } | ForEach-Object { Write-Host "  http://$($_):$Port/" }
} else {
    Write-Host "ad360 is running at $prefix  (Ctrl+C to stop; collectors every $refresh s)"
}
$prefix = "http://localhost:$Port/"
[void](Start-Collection)

# GPO change watcher: LDAP change notifications in a third runspace (config gpo.enabled and gpo.watch, both default on).
$gpoWatch = $null
if ($null -eq $cfg.gpo -or (($null -eq $cfg.gpo.enabled -or $cfg.gpo.enabled) -and ($null -eq $cfg.gpo.watch -or $cfg.gpo.watch))) {
    $wrs = [runspacefactory]::CreateRunspace(); $wrs.Open()
    $gpoWatch = [powershell]::Create(); $gpoWatch.Runspace = $wrs
    [void]$gpoWatch.AddScript("Set-Location '$PSScriptRoot'; & '$PSScriptRoot\gpo\Watch-GpoChanges.ps1' 3>`$null")
    [void]$gpoWatch.BeginInvoke()
    Write-Host "GPO change watcher started (log: data\gpo-cache\watcher.log)"
}
if (-not $NoBrowser) { Start-Process $prefix }

$dataNames = 'summary', 'ad-layout', 'connect-sync', 'cloud-sync', 'overlap', 'sync-expected', 'hardening', 'pqc', 'gpo', 'gpo-effective', 'gpo-catalog'
try {
    while ($listener.IsListening) {
        $task = $listener.GetContextAsync()
        while (-not $task.Wait(500)) { Update-Collection }
        Update-Collection
        $ctx = $task.Result
        try {
            $path = $ctx.Request.Url.AbsolutePath
            $method = $ctx.Request.HttpMethod
            # Only accept requests addressed to a name this server owns (blocks DNS-rebinding style access).
            $hostHdr = ($ctx.Request.UserHostName -split ':')[0]
            if ($hostHdr -notin $allowedHosts) { Send-Response $ctx 403 'text/plain' ([Text.Encoding]::UTF8.GetBytes('Forbidden')); continue }
            # Remote mode: Windows sign-in is required and the user must be in an allowed group.
            if ($remote) {
                $u = $ctx.User
                $okUser = $u -and $u.Identity.IsAuthenticated -and @($allowedGroups | Where-Object { $u.IsInRole($_) }).Count
                if (-not $okUser) { Send-Response $ctx 403 'text/plain' ([Text.Encoding]::UTF8.GetBytes("Forbidden: $($u.Identity.Name) is not in an allowed group")); continue }
            }

            if ($method -eq 'GET' -and ($path -eq '/' -or $path -eq '/index.html')) { Send-File $ctx (Join-Path $webRoot 'index.html') }
            elseif ($method -eq 'GET' -and $path -match '^/data/([a-z\-]+)\.json$' -and $Matches[1] -in $dataNames) {
                $f = Join-Path $dataDir "$($Matches[1]).json"
                if (Test-Path $f) { Send-File $ctx $f } else { Send-Json $ctx @{ missing = $true } 404 }
            }
            elseif ($method -eq 'GET' -and $path -eq '/api/status') {
                $mg = $null; try { $mg = Get-MgContext } catch { }
                Send-Json $ctx @{
                    collecting = [bool]$collect.ps
                    lastStartUtc = if ($collect.lastStart) { ConvertTo-Ad360Utc $collect.lastStart } else { $null }
                    lastEndUtc = if ($collect.lastEnd) { ConvertTo-Ad360Utc $collect.lastEnd } else { $null }
                    nextRunUtc = ConvertTo-Ad360Utc $collect.next
                    refreshSeconds = $refresh
                    graph = if ($mg) { @{ signedIn = $true; account = "$($mg.Account)"; mode = $cfg.cloudSync.graphMode } } else { @{ signedIn = $false; mode = $cfg.cloudSync.graphMode } }
                    server = $env:COMPUTERNAME
                }
            }
            elseif ($method -eq 'POST' -and $path -eq '/api/refresh') {
                # Requires a custom header so a cross-site form post can't trigger it.
                if ($ctx.Request.Headers['X-Ad360'] -ne '1') { Send-Json $ctx @{ error = 'missing header' } 400; continue }
                $started = Start-Collection
                Send-Json $ctx @{ started = $started }
            }
            elseif ($method -eq 'GET' -and $path -match '^/static/([A-Za-z0-9_\-]+\.(js|css|svg|ico))$') { Send-File $ctx (Join-Path $webRoot $Matches[1]) }
            else { Send-Response $ctx 404 'text/plain' ([Text.Encoding]::UTF8.GetBytes('Not found')) }
        } catch {
            Write-Warning "Request failed: $($_.Exception.Message)"
            try { $ctx.Response.Abort() } catch { }
        }
    }
} finally {
    $listener.Stop(); $listener.Close()
    if ($collect.ps) { $collect.ps.Stop(); $collect.ps.Dispose() }
    if ($gpoWatch) { try { $gpoWatch.Stop(); $gpoWatch.Runspace.Dispose(); $gpoWatch.Dispose() } catch { } }
    Write-Host 'ad360 stopped.'
}
