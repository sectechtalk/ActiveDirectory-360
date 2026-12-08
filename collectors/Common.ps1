# Shared helpers for ad360 collectors. Everything here is read-only.

Set-StrictMode -Off

function Get-Ad360Root { Split-Path -Parent $PSScriptRoot }

function Get-Ad360Config {
    $path = Join-Path (Get-Ad360Root) 'config.json'
    Get-Content -Raw -Path $path | ConvertFrom-Json
}

function Get-Ad360DataDir {
    $dir = Join-Path (Get-Ad360Root) 'data'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $dir
}

function New-Ad360Finding {
    param(
        [ValidateSet('bad', 'warn', 'info', 'ok')][string]$Severity,
        [string]$Area,
        [string]$Title,
        [string]$Detail
    )
    [pscustomobject]@{ severity = $Severity; area = $Area; title = $Title; detail = $Detail }
}

function ConvertTo-Ad360Utc {
    # ADSync returns UTC values with Kind=Unspecified; AD cmdlets return local times.
    param($Value, [switch]$AssumeUtc)
    if ($null -eq $Value) { return $null }
    $d = [datetime]$Value
    if ($AssumeUtc -and $d.Kind -ne [DateTimeKind]::Utc) { $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }
    elseif ($d.Kind -eq [DateTimeKind]::Unspecified -or $d.Kind -eq [DateTimeKind]::Local) { $d = $d.ToUniversalTime() }
    $d.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Write-Ad360Data {
    param([string]$Name, $Object)
    $dir = Get-Ad360DataDir
    $tmp = Join-Path $dir "$Name.json.tmp"
    $dst = Join-Path $dir "$Name.json"
    $json = $Object | ConvertTo-Json -Depth 12
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding $false))
    Move-Item -Path $tmp -Destination $dst -Force
}

function Read-Ad360Data {
    param([string]$Name)
    $p = Join-Path (Get-Ad360DataDir) "$Name.json"
    if (Test-Path $p) { Get-Content -Raw $p | ConvertFrom-Json } else { $null }
}

function Test-Ad360Port {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 1500)
    $c = New-Object Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($HostName, $Port, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $c.Connected
        if ($ok) { $c.EndConnect($ar) }
        $ok
    } catch { $false } finally { $c.Close() }
}

function Get-Ad360ServiceInfo {
    param([string]$Name, [string]$ExePath)
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $svc) { return [pscustomobject]@{ name = $Name; installed = $false } }
    $exe = $ExePath
    if (-not $exe -and $svc.PathName) { $exe = ($svc.PathName -replace '^"([^"]+)".*$', '$1') -replace '\s+-.*$', '' }
    $ver = $null
    if ($exe -and (Test-Path $exe)) { $ver = (Get-Item $exe).VersionInfo.ProductVersion }
    [pscustomobject]@{
        name      = $Name
        installed = $true
        display   = $svc.DisplayName
        state     = $svc.State
        startMode = $svc.StartMode
        account   = $svc.StartName
        version   = $ver
    }
}

# GET from Microsoft Graph (all pages). Uses the token Start-Ad360.ps1 hands the collector runspace when present,
# otherwise the Graph PowerShell session. Returns $null when neither is available.
function Invoke-Ad360GraphList {
    param([string]$Uri, [switch]$Eventual)
    $token = Get-Variable -Name Ad360GraphToken -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    $headers = @{}
    if ($Eventual) { $headers['ConsistencyLevel'] = 'eventual' }
    $useSdk = $false
    if (-not $token) {
        try { Import-Module Microsoft.Graph.Authentication -Verbose:$false -ErrorAction Stop; $useSdk = [bool](Get-MgContext) } catch { }
        if (-not $useSdk) { return $null }
    }
    $items = @()
    $next = $Uri
    while ($next) {
        if ($token) {
            $headers['Authorization'] = "Bearer $token"
            $page = Invoke-RestMethod -Method GET -Uri $next -Headers $headers -ErrorAction Stop
        } else {
            $page = Invoke-MgGraphRequest -Method GET -Uri $next -Headers $headers -OutputType PSObject -ErrorAction Stop
        }
        $items += @($page.value)
        $next = $page.'@odata.nextLink'
    }
    , $items
}

# Is DN $Child equal to or under DN $Parent? (case-insensitive)
function Test-Ad360DnUnder {
    param([string]$Child, [string]$Parent)
    if (-not $Child -or -not $Parent) { return $false }
    $c = $Child.Trim().ToLowerInvariant() -replace '\s*,\s*', ','
    $p = $Parent.Trim().ToLowerInvariant() -replace '\s*,\s*', ','
    ($c -eq $p) -or $c.EndsWith(",$p")
}
