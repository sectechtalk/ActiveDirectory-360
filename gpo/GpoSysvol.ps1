# Reads a GPO's files from SYSVOL over SMB (the DC ad360 is bound to, so AD and SYSVOL come from the same DC).
# Also builds the explain-text catalog from the Central Store (ADMX/ADML) for the pop-out panel.

Set-StrictMode -Off

if (-not ('AdhNet.Mpr' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace AdhNet {
  public static class Mpr {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public class NETRESOURCE { public int dwScope; public int dwType; public int dwDisplayType; public int dwUsage; public string lpLocalName; public string lpRemoteName; public string lpComment; public string lpProvider; }
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(NETRESOURCE r, string password, string user, int flags);
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
    public static int Connect(string unc, string user, string password) { var r = new NETRESOURCE(); r.dwType = 0; r.lpRemoteName = unc; return WNetAddConnection2(r, password, user, 0); }
    public static int Disconnect(string unc) { return WNetCancelConnection2(unc, 0, true); }
  }
}
'@
}

# With a credential, open \\dc\SYSVOL once with it (same pattern as the hardening checks). Without one, the
# current Windows sign-in is used.
function Connect-GpoSysvol {
    param($Ctx)
    if (-not $Ctx.credential -or $Ctx.sysvolConnected) { return }
    $n = $Ctx.credential.GetNetworkCredential()
    $user = if ($n.Domain) { "$($n.Domain)\$($n.UserName)" } else { $n.UserName }
    $rc = [AdhNet.Mpr]::Connect("\\$($Ctx.host)\SYSVOL", $user, $n.Password)
    if ($rc -ne 0 -and $rc -ne 1219) { throw "SMB sign-in to \\$($Ctx.host)\SYSVOL failed (Win32 error $rc)" }
    $Ctx.sysvolConnected = $true
}
function Disconnect-GpoSysvol { param($Ctx) if ($Ctx.sysvolConnected) { [void][AdhNet.Mpr]::Disconnect("\\$($Ctx.host)\SYSVOL"); $Ctx.sysvolConnected = $false } }

function Get-GpoSysvolRoot { param($Ctx, [string]$Guid) "\\$($Ctx.host)\SYSVOL\$($Ctx.dnsDomain)\Policies\$Guid" }

function Read-GpoText {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
    if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($b, 3, $b.Length - 3) }
    # UTF-16 without BOM: every other byte zero in the first characters.
    if ($b.Length -ge 4 -and $b[1] -eq 0 -and $b[3] -eq 0) { return [Text.Encoding]::Unicode.GetString($b) }
    [Text.Encoding]::UTF8.GetString($b)
}

# Fills $Gpo.settings, .files, .description, .sysvolVersion, .sysvolInSync from SYSVOL.
function Read-GpoSysvol {
    param($Ctx, $Gpo)
    Connect-GpoSysvol $Ctx
    $root = Get-GpoSysvolRoot $Ctx $Gpo.guid
    $settings = New-Object Collections.ArrayList
    $errors = @()
    if (-not (Test-Path -LiteralPath $root)) {
        $Gpo.sysvolInSync = $false; $Gpo.sysvolError = "Folder missing: $root"; $Gpo.settings = @(); $Gpo.files = @()
        return
    }
    $ini = ConvertFrom-GpoIni (Read-GpoText "$root\GPT.INI")
    $Gpo.sysvolVersion = if ($ini['General'] -and $ini['General']['Version']) { [int64]$ini['General']['Version'] } else { $null }
    $Gpo.sysvolInSync = ($Gpo.sysvolVersion -eq $Gpo.versionNumber)
    $cmt = Read-GpoText "$root\GPO.cmt"
    $Gpo.description = if ($cmt) { $cmt.TrimEnd([char]0).Trim() } else { $null }

    $add = { param($list) foreach ($s in @($list)) { [void]$settings.Add($s) } }
    $sidNames = $Ctx.sidNames
    foreach ($half in @(@{ dir = 'Machine'; scope = 'computer' }, @{ dir = 'User'; scope = 'user' })) {
        $d = "$root\$($half.dir)"
        if (-not (Test-Path -LiteralPath $d)) { continue }
        try {
            $pol = "$d\Registry.pol"
            if (Test-Path -LiteralPath $pol) { & $add (ConvertFrom-GpoRegistryPol ([IO.File]::ReadAllBytes($pol)) $half.scope) }
        } catch { $errors += "$($half.dir)\Registry.pol: $($_.Exception.Message)" }
        if ($half.scope -eq 'computer') {
            try {
                $inf = Read-GpoText "$d\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
                if ($inf) {
                    # Resolve the SIDs the template mentions so the display shows names.
                    foreach ($m in [regex]::Matches($inf, '\*?(S-1-[\d\-]+)')) { [void](Resolve-GpoSid $Ctx $m.Groups[1].Value) }
                    & $add (ConvertFrom-GpoSecurityTemplate $inf $sidNames)
                }
            } catch { $errors += "GptTmpl.inf: $($_.Exception.Message)" }
            try { $csv = Read-GpoText "$d\Microsoft\Windows NT\Audit\audit.csv"; if ($csv) { & $add (ConvertFrom-GpoAuditCsv $csv) } } catch { $errors += "audit.csv: $($_.Exception.Message)" }
        }
        foreach ($sf in 'scripts.ini', 'psscripts.ini') {
            try { $t = Read-GpoText "$d\Scripts\$sf"; if ($t) { & $add (ConvertFrom-GpoScriptsIni $t $half.scope ($sf -replace '\.ini$', '')) } } catch { $errors += "$($half.dir)\Scripts\$($sf): $($_.Exception.Message)" }
        }
        $pref = "$d\Preferences"
        if (Test-Path -LiteralPath $pref) {
            foreach ($x in Get-ChildItem -LiteralPath $pref -Recurse -Filter *.xml -File -ErrorAction SilentlyContinue) {
                try { & $add (ConvertFrom-GpoPreferenceXml (Read-GpoText $x.FullName) $half.scope $x.Directory.Name) } catch { $errors += "$($x.FullName): $($_.Exception.Message)" }
            }
        }
    }
    # Every file in the GPO folder with its hash: lets ad360 notice SYSVOL edits that skipped the version bump,
    # and is the file list a full backup needs (scripts, MSIs referenced by path are listed by the settings).
    $files = @()
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue) {
            $h = $null
            try { $fs = [IO.File]::OpenRead($f.FullName); try { $h = ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant() } finally { $fs.Dispose() } } catch { }
            $files += [ordered]@{ path = $f.FullName.Substring($root.Length + 1); size = [int64]$f.Length; sha256 = $h; modified = $f.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ') }
        }
    } finally { $sha.Dispose() }
    $Gpo.settings = @($settings.ToArray() | Sort-Object { $_.scope }, { $_.source }, { $_.path }, { $_.name })
    $Gpo.files = @($files | Sort-Object { $_.path })
    $Gpo.sysvolError = if ($errors.Count) { $errors -join '; ' } else { $null }
}

# ---------------- explain text: ADMX/ADML catalog ----------------
# Index: "hklm|software\policies\...|valuename" -> @{ policy; displayName; explain; category; admx; supportedOn }
function Get-GpoPolicyDefinitionsPath {
    param($Ctx)
    $central = "\\$($Ctx.host)\SYSVOL\$($Ctx.dnsDomain)\Policies\PolicyDefinitions"
    if (Test-Path -LiteralPath $central) { return $central }
    "$env:windir\PolicyDefinitions"
}

function Build-GpoAdmxCatalog {
    param([string]$Path, [string]$Culture = 'en-US')
    $index = @{}
    $policies = New-Object Collections.ArrayList
    $resolve = {
        param([hashtable]$strings, [string]$ref)
        if ($ref -match '^\$\(string\.(.+)\)$') { $v = $strings[$Matches[1]]; if ($v) { return $v } }
        $ref
    }
    foreach ($admx in Get-ChildItem -LiteralPath $Path -Filter *.admx -File -ErrorAction SilentlyContinue) {
        try { [xml]$x = Read-GpoText $admx.FullName } catch { continue }
        $adml = Join-Path (Join-Path $Path $Culture) ($admx.BaseName + '.adml')
        $strings = @{}
        if (Test-Path -LiteralPath $adml) {
            try {
                [xml]$l = Read-GpoText $adml
                foreach ($s in $l.SelectNodes('//*[local-name()="string"]')) { $strings[$s.GetAttribute('id')] = $s.InnerText }
            } catch { }
        }
        foreach ($p in $x.SelectNodes('//*[local-name()="policy"]')) {
            $info = [ordered]@{
                policy      = $p.GetAttribute('name')
                displayName = & $resolve $strings $p.GetAttribute('displayName')
                explain     = & $resolve $strings $p.GetAttribute('explainText')
                category    = $(if ($c = $p.SelectSingleNode('*[local-name()="parentCategory"]')) { $c.GetAttribute('ref') })
                supportedOn = $(if ($c = $p.SelectSingleNode('*[local-name()="supportedOn"]')) { $c.GetAttribute('ref') })
                admx        = $admx.Name
            }
            $pi = $policies.Add($info)
            $hives = switch ($p.GetAttribute('class')) { 'Machine' { , @('hklm') } 'User' { , @('hkcu') } default { , @('hklm', 'hkcu') } }
            $key = $p.GetAttribute('key')
            $pairs = @()
            if ($p.GetAttribute('valueName')) { $pairs += , @($key, $p.GetAttribute('valueName')) }
            foreach ($el in $p.SelectNodes('*[local-name()="elements"]/*')) {
                $k = if ($el.GetAttribute('key')) { $el.GetAttribute('key') } else { $key }
                if ($el.GetAttribute('valueName')) { $pairs += , @($k, $el.GetAttribute('valueName')) }
                elseif ($el.LocalName -eq 'list') { $pairs += , @($k, '*') }
            }
            foreach ($it in $p.SelectNodes('.//*[local-name()="item"]')) {
                $k = if ($it.GetAttribute('key')) { $it.GetAttribute('key') } else { $key }
                if ($it.GetAttribute('valueName')) { $pairs += , @($k, $it.GetAttribute('valueName')) }
            }
            foreach ($pr in $pairs) {
                foreach ($h in $hives) {
                    $ik = "$h|$($pr[0])|$($pr[1])".ToLowerInvariant()
                    if (-not $index.Contains($ik)) { $index[$ik] = $pi }
                }
            }
        }
    }
    # Policies once, plus key -> policy number, so shared policies aren't repeated in the JSON.
    [ordered]@{ policies = @($policies.ToArray()); index = $index }
}

# Look up the explain text for one setting: ADMX for registry.pol entries, the bundled catalog for security settings.
function Get-GpoSettingExplain {
    param($Setting, $Admx, $SecurityCatalog)
    if ($Setting.source -like 'registry.pol/*' -and $Admx) {
        $hive, $rest = $Setting.path -split '\\', 2
        foreach ($k in "$hive|$rest|$($Setting.name)", "$hive|$rest|*") {
            $i = $Admx.index[$k.ToLowerInvariant()]
            if ($null -ne $i) { return $Admx.policies[[int]$i] }
        }
        return $null
    }
    if ($SecurityCatalog) {
        $sec = $SecurityCatalog[$Setting.source]
        if ($sec) {
            $p = $sec[$Setting.path]
            if ($p -and $p[$Setting.name]) { return $p[$Setting.name] }
        }
    }
    $null
}
