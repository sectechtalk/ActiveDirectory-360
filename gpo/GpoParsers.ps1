# Pure parsers for the files and attributes that make up a GPO. Nothing here touches the network.
# Every setting comes out as one entry with the same keys as the ADMIN01 baseline YAML:
#   scope (computer|user), source, path, name, value, type   (+ display, when a friendlier value exists)

Set-StrictMode -Off

# Client-side extension GUIDs (gPCMachineExtensionNames / gPCUserExtensionNames) -> display names.
$script:GpoCseNames = @{
    '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' = 'Administrative Templates'
    '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' = 'Security'
    '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}' = 'Advanced Audit Policy'
    '{42B5FAAE-6536-11D2-AE5A-0000F87571E3}' = 'Scripts'
    '{C6DC5466-785A-11D2-84D0-00C04FB169F7}' = 'Software Installation'
    '{25537BA6-77A8-11D2-9B6C-0000F8080861}' = 'Folder Redirection'
    '{B1BE8D72-6EAC-11D2-A4EA-00C04F79F83A}' = 'EFS Recovery'
    '{E437BC1C-AA7D-11D2-A382-00C04F991E27}' = 'IP Security'
    '{0ACDD40C-75AC-47AB-BAA0-BF6DE7E7FE63}' = 'Wireless'
    '{D76B9641-3288-4F75-942D-087DE603E3EA}' = 'LAPS (legacy)'
    '{17D89FEC-5C44-4972-B12D-241CAEF74509}' = 'Preferences: Local Users and Groups'
    '{B087BE9D-ED37-454F-AF9C-04291E351182}' = 'Preferences: Registry'
    '{7150F9BF-48AD-4DA4-A49C-29EF4A8369BA}' = 'Preferences: Files'
    '{6232C319-91AC-4931-9385-E70C2B099F0E}' = 'Preferences: Folders'
    '{5794DAFD-BE60-433F-88A2-1A31939AC01F}' = 'Preferences: Drive Maps'
    '{AADCED64-746C-4633-A97C-D61349046527}' = 'Preferences: Scheduled Tasks'
    '{91FBB303-0CD5-4055-BF42-E512A681B325}' = 'Preferences: Services'
    '{C418DD9D-0D14-4EFB-8FBF-CFE535C8FAC7}' = 'Preferences: Shortcuts'
    '{0E28E245-9368-4853-AD84-6DA3BA35BB75}' = 'Preferences: Environment'
    '{74EE6C03-5363-4554-B161-627540339CAB}' = 'Preferences: Ini Files'
    '{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}' = 'Preferences: Printers'
    '{E62688F0-25FD-4C90-BFF5-F508B9D2E31F}' = 'Preferences: Power Options'
    '{728EE579-943C-4519-9EF7-AB56765798ED}' = 'Preferences: Data Sources'
}

# "[{cse}{tool}][{cse}{tool}...]" -> list of @{ cse; tools; name }
function ConvertFrom-GpoExtensionNames {
    param([string]$Value)
    $out = @()
    foreach ($m in [regex]::Matches("$Value", '\[([^\]]+)\]')) {
        $guids = @([regex]::Matches($m.Groups[1].Value, '\{[0-9A-Fa-f\-]{36}\}') | ForEach-Object { $_.Value.ToUpperInvariant() })
        if (-not $guids.Count) { continue }
        $name = $script:GpoCseNames[$guids[0]]
        $out += [ordered]@{ cse = $guids[0]; name = if ($name) { $name } else { $guids[0] }; tools = @($guids | Select-Object -Skip 1) }
    }
    , $out
}

# gPLink: "[LDAP://cn={GUID},cn=policies,cn=system,DC=x;0][...]". The LAST entry is link order 1.
# Options: bit 0 = link disabled, bit 1 = enforced.
function ConvertFrom-GpoLink {
    param([string]$Value)
    $raw = @([regex]::Matches("$Value", '\[LDAP://([^;\]]+);(\d+)\]'))
    $n = $raw.Count
    $out = @()
    for ($i = 0; $i -lt $n; $i++) {
        $dn = $raw[$i].Groups[1].Value
        $opt = [int]$raw[$i].Groups[2].Value
        $guid = if ($dn -match '(\{[0-9A-Fa-f\-]{36}\})') { $Matches[1].ToUpperInvariant() } else { $null }
        $out += [ordered]@{ gpo = $guid; gpoDn = $dn; order = $n - $i; enabled = -not [bool]($opt -band 1); enforced = [bool]($opt -band 2) }
    }
    , @($out | Sort-Object { $_.order })
}

# gPCWQLFilter: "[contoso.example;{ID};0]" -> "{ID}"
function ConvertFrom-GpoWqlFilterRef {
    param([string]$Value)
    if ("$Value" -match ';(\{[0-9A-Fa-f\-]{36}\});') { $Matches[1].ToUpperInvariant() } else { $null }
}

# msWMI-Parm2: "1;3;10;<len>;WQL;root\CIMv2;SELECT ...;" (count;then per query: lang-len;lang;ns-len;ns;q-len;query)
# Real format: "<count>;" then for each query "<n>;<n>;<n>;WQL;<namespace>;<query>;". Lengths vary by writer, so
# take the pieces after each "WQL;".
function ConvertFrom-GpoWmiQueries {
    param([string]$Value)
    $out = @()
    $parts = "$Value" -split ';'
    for ($i = 0; $i -lt $parts.Count; $i++) {
        if ($parts[$i] -eq 'WQL' -and $i + 2 -lt $parts.Count) { $out += [ordered]@{ namespace = $parts[$i + 1]; query = $parts[$i + 2] }; $i += 2 }
    }
    , $out
}

# GPT.INI / scripts.ini style INI -> ordered @{ section = ordered @{ key = value } }
function ConvertFrom-GpoIni {
    param([string]$Text)
    $r = [ordered]@{}; $sec = ''
    foreach ($line in ($Text -split "`r?`n")) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith(';')) { continue }
        if ($t -match '^\[(.+)\]$') { $sec = $Matches[1]; if (-not $r.Contains($sec)) { $r[$sec] = [ordered]@{} }; continue }
        $eq = $t.IndexOf('='); if ($eq -lt 0) { continue }
        if (-not $r.Contains($sec)) { $r[$sec] = [ordered]@{} }
        $r[$sec][$t.Substring(0, $eq).Trim()] = $t.Substring($eq + 1).Trim()
    }
    $r
}

# GPO version: high 16 bits = user, low 16 bits = computer.
function ConvertFrom-GpoVersion { param($Value) $v = [int64]$Value; [ordered]@{ user = [int](($v -shr 16) -band 0xFFFF); computer = [int]($v -band 0xFFFF) } }

function New-GpoSetting {
    param([string]$Scope, [string]$Source, [string]$Path, [string]$Name, $Value, [string]$Type, $Display)
    $o = [ordered]@{ scope = $Scope; source = $Source; path = $Path; name = $Name; value = if ($null -eq $Value) { '' } else { [string]$Value }; type = $Type }
    if ($null -ne $Display -and "$Display" -ne '' -and "$Display" -ne $o.value) { $o.display = [string]$Display }
    $o
}

# ---------------- Registry.pol (PReg) ----------------
function ConvertFrom-GpoRegistryPol {
    param([byte[]]$Bytes, [ValidateSet('computer', 'user')][string]$Scope)
    $out = New-Object Collections.ArrayList
    if (-not $Bytes -or $Bytes.Length -lt 8) { return , @() }
    if ([Text.Encoding]::ASCII.GetString($Bytes, 0, 4) -ne 'PReg') { throw 'Not a Registry.pol (PReg) file' }
    $types = @{ 0 = 'REG_NONE'; 1 = 'REG_SZ'; 2 = 'REG_EXPAND_SZ'; 3 = 'REG_BINARY'; 4 = 'REG_DWORD'; 5 = 'REG_DWORD_BIG_ENDIAN'; 6 = 'REG_LINK'; 7 = 'REG_MULTI_SZ'; 11 = 'REG_QWORD' }
    $hive = if ($Scope -eq 'computer') { 'HKLM' } else { 'HKCU' }
    $src = if ($Scope -eq 'computer') { 'registry.pol/machine' } else { 'registry.pol/user' }
    $u = [Text.Encoding]::Unicode
    $b = $Bytes; $i = 8
    while ($i + 1 -lt $b.Length) {
        if (-not ($b[$i] -eq 0x5B -and $b[$i + 1] -eq 0)) { break }
        $i += 2
        $s = $i; while ($i + 1 -lt $b.Length -and -not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }; $key = $u.GetString($b, $s, $i - $s); $i += 4
        $s = $i; while ($i + 1 -lt $b.Length -and -not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }; $val = $u.GetString($b, $s, $i - $s); $i += 4
        $type = [BitConverter]::ToUInt32($b, $i); $i += 6
        $size = [BitConverter]::ToUInt32($b, $i); $i += 6
        $data = New-Object byte[] $size; if ($size) { [Array]::Copy($b, $i, $data, 0, $size) }; $i += $size
        $i += 2
        $tn = $types[[int]$type]; if (-not $tn) { $tn = "type$type" }
        switch ([int]$type) {
            { $_ -in 1, 2 } { $v = $u.GetString($data).TrimEnd([char]0) }
            7 { $v = ($u.GetString($data).TrimEnd([char]0) -split [char]0) -join ' | ' }
            4 { $v = if ($size -ge 4) { [BitConverter]::ToUInt32($data, 0) } else { '' } }
            5 { $v = if ($size -ge 4) { [uint32]($data[0] * 16777216 + $data[1] * 65536 + $data[2] * 256 + $data[3]) } else { '' } }
            11 { $v = if ($size -ge 8) { [BitConverter]::ToUInt64($data, 0) } else { '' } }
            default { $v = ($data | ForEach-Object { $_.ToString('x2') }) -join '' }
        }
        # "**del.X" deletes value X, "**delvals." deletes every value in the key: GP directives.
        $name = $val
        if ($val -like '`*`*del.*') { $name = $val.Substring(6); $tn = 'directive:delete'; $v = '(delete)' }
        elseif ($val -like '`*`**') { $tn = "directive:$tn" }
        [void]$out.Add((New-GpoSetting -Scope $Scope -Source $src -Path "$hive\$key" -Name $name -Value $v -Type $tn))
    }
    , @($out.ToArray())
}

# ---------------- GptTmpl.inf (security template) ----------------
$script:GpoAuditValues = @{ '0' = 'No auditing'; '1' = 'Success'; '2' = 'Failure'; '3' = 'Success and Failure' }
$script:GpoServiceStart = @{ '2' = 'Automatic'; '3' = 'Manual'; '4' = 'Disabled' }
$script:GpoSecRegTypes = @{ '1' = 'REG_SZ'; '2' = 'REG_EXPAND_SZ'; '3' = 'REG_BINARY'; '4' = 'REG_DWORD'; '7' = 'REG_MULTI_SZ' }

# $SidNames: optional hashtable SID -> name, used for the display of SID lists.
function ConvertFrom-GpoSecurityTemplate {
    param([string]$Text, [hashtable]$SidNames = @{})
    $out = New-Object Collections.ArrayList
    $section = ''
    $resolve = {
        param([string]$list)
        @(foreach ($p in ($list -split '\s*,\s*' | Where-Object { $_ })) {
                $sid = $p.TrimStart('*')
                if ($p.StartsWith('*') -and $SidNames[$sid]) { $SidNames[$sid] } else { $p }
            }) -join ', '
    }
    foreach ($line in ($Text -split "`r?`n")) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith(';')) { continue }
        if ($t -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
        if ($section -in 'Unicode', 'Version') { continue }
        $eq = $t.IndexOf('=')
        switch ($section) {
            'Registry Values' {
                if ($eq -lt 0) { continue }
                $n = $t.Substring(0, $eq).Trim(); $v = $t.Substring($eq + 1).Trim()
                $c = $v.IndexOf(','); $rt = if ($c -ge 0) { $v.Substring(0, $c) } else { $v }; $rv = if ($c -ge 0) { $v.Substring($c + 1) } else { '' }
                $tn = $script:GpoSecRegTypes[$rt]; if (-not $tn) { $tn = "type$rt" }
                [void]$out.Add((New-GpoSetting computer secedit 'Registry Values' $n $rv.Trim('"') $tn))
            }
            'Privilege Rights' {
                if ($eq -lt 0) { continue }
                $n = $t.Substring(0, $eq).Trim(); $v = ($t.Substring($eq + 1).Trim() -replace '\s*,\s*', ', ')
                [void]$out.Add((New-GpoSetting computer secedit 'Privilege Rights' $n $v 'principals' (& $resolve $v)))
            }
            'Event Audit' {
                if ($eq -lt 0) { continue }
                $n = $t.Substring(0, $eq).Trim(); $v = $t.Substring($eq + 1).Trim()
                [void]$out.Add((New-GpoSetting computer secedit 'Event Audit' $n $v 'value' $script:GpoAuditValues[$v]))
            }
            'Group Membership' {
                if ($eq -lt 0) { continue }
                $n = $t.Substring(0, $eq).Trim(); $v = ($t.Substring($eq + 1).Trim() -replace '\s*,\s*', ', ')
                $disp = $n
                if ($n -match '^\*?(S-[\d\-]+)__(Members|Memberof)$' -and $SidNames[$Matches[1]]) { $disp = "$($SidNames[$Matches[1]])__$($Matches[2])" }
                [void]$out.Add((New-GpoSetting computer secedit 'Group Membership' $n $v 'principals' $(if ($v) { "$disp = $(& $resolve $v)" } else { "$disp = (empty)" })))
            }
            'Service General Setting' {
                # "Name",start,"SDDL"
                if ($t -match '^"?([^",]+)"?\s*,\s*(\d)\s*,\s*"?(.*?)"?$') {
                    [void]$out.Add((New-GpoSetting computer secedit 'Service General Setting' $Matches[1] "$($Matches[2]),$($Matches[3])" 'service' "start=$($script:GpoServiceStart[$Matches[2]]); acl=$($Matches[3])"))
                }
            }
            { $_ -in 'File Security', 'Registry Keys' } {
                # "path",mode,"SDDL"
                if ($t -match '^"([^"]+)"\s*,\s*(\d)\s*,\s*"?(.*?)"?$') {
                    [void]$out.Add((New-GpoSetting computer secedit $section $Matches[1] "$($Matches[2]),$($Matches[3])" 'acl'))
                }
            }
            default {
                if ($eq -lt 0) { [void]$out.Add((New-GpoSetting computer secedit $section $t '' 'line')); continue }
                $n = $t.Substring(0, $eq).Trim().Trim('"'); $v = $t.Substring($eq + 1).Trim().Trim('"')
                [void]$out.Add((New-GpoSetting computer secedit $section $n $v 'value'))
            }
        }
    }
    , @($out.ToArray())
}

# ---------------- audit.csv (Advanced Audit Policy) ----------------
function ConvertFrom-GpoAuditCsv {
    param([string]$Text)
    $out = @()
    $rows = @($Text | ConvertFrom-Csv)
    foreach ($r in $rows) {
        if ($r.Subcategory) {
            $v = $r.'Inclusion Setting'; if ($r.'Exclusion Setting') { $v = "$v (exclude: $($r.'Exclusion Setting'))" }
            $out += New-GpoSetting computer auditpol "Advanced Audit\$($r.'Policy Target')" $r.Subcategory $v 'audit'
        } elseif ($r.'Policy Target' -or $r.'Setting Value') {
            # Global options (e.g. "Option:CrashOnAuditFail") have no subcategory GUID.
            $n = if ($r.'Subcategory GUID') { $r.'Subcategory GUID' } else { $r.'Policy Target' }
            $out += New-GpoSetting computer auditpol 'Audit Options' $n $r.'Setting Value' 'audit-option'
        }
    }
    , $out
}

# ---------------- scripts.ini / psscripts.ini ----------------
function ConvertFrom-GpoScriptsIni {
    param([string]$Text, [string]$Scope, [string]$Kind = 'scripts')
    $out = @()
    $ini = ConvertFrom-GpoIni $Text
    foreach ($sec in $ini.Keys) {
        $s = $ini[$sec]
        $ids = @($s.Keys | Where-Object { $_ -match '^(\d+)CmdLine$' } | ForEach-Object { [int]($_ -replace 'CmdLine', '') } | Sort-Object)
        foreach ($i in $ids) { $out += New-GpoSetting $Scope $Kind $sec "$i" ("$($s["${i}CmdLine"]) $($s["${i}Parameters"])").Trim() 'script' }
        foreach ($k in @($s.Keys | Where-Object { $_ -notmatch '^\d+(CmdLine|Parameters)$' })) { $out += New-GpoSetting $Scope $Kind $sec $k $s[$k] 'value' }
    }
    , $out
}

# ---------------- Group Policy Preferences XML ----------------
# One entry per preference item. cpassword values (MS14-025) are never stored: they are replaced by a marker,
# and the entry is flagged so the collector can raise a finding.
function ConvertFrom-GpoPreferenceXml {
    param([string]$Text, [string]$Scope, [string]$Kind)
    $out = @()
    try { [xml]$x = $Text } catch { return , @((New-GpoSetting $Scope "preferences/$Kind" '(file)' '(parse error)' $_.Exception.Message 'error')) }
    $root = $x.DocumentElement
    if (-not $root) { return , @() }
    foreach ($item in $root.SelectNodes('.//*[@uid]')) {
        $props = $item.SelectSingleNode('*[local-name()="Properties"]')
        $pairs = @()
        $secret = $false
        if ($props) {
            foreach ($a in $props.Attributes) {
                if ($a.LocalName -eq 'cpassword') { if ($a.Value) { $secret = $true; $pairs += 'cpassword=(redacted: a password is stored in this GPO)' }; continue }
                if ($a.Value -ne '') { $pairs += "$($a.LocalName)=$($a.Value)" }
            }
            foreach ($c in $props.SelectNodes('.//*')) {
                $attrs = @($c.Attributes | Where-Object { $_.LocalName -ne 'cpassword' -and $_.Value -ne '' } | ForEach-Object { "$($_.LocalName)=$($_.Value)" })
                if ($attrs.Count) { $pairs += "$($c.LocalName){$($attrs -join ', ')}" }
            }
        }
        $filters = $item.SelectSingleNode('*[local-name()="Filters"]')
        if ($filters -and $filters.HasChildNodes) { $pairs += "filters{$($filters.InnerXml.Length) chars}" }
        $path = if ($props -and $props.GetAttribute('key')) { "$($props.GetAttribute('hive'))\$($props.GetAttribute('key'))" } else { $item.LocalName }
        $nm = if ($props -and $props.GetAttribute('name')) { $props.GetAttribute('name') } elseif ($item.GetAttribute('name')) { $item.GetAttribute('name') } else { $item.GetAttribute('uid') }
        $type = if ($secret) { 'preference:secret' } else { 'preference' }
        $s = New-GpoSetting $Scope "preferences/$Kind" $path $nm ($pairs -join '; ') $type
        $s.uid = $item.GetAttribute('uid')
        if ($item.GetAttribute('changed')) { $s.changed = $item.GetAttribute('changed') }
        $out += $s
    }
    , $out
}

# Settings in these secedit sections apply to domain accounts only from GPOs linked at the domain (read by DCs).
$script:GpoDomainOnlySections = 'System Access|Kerberos Policy'
$script:GpoDomainOnlyNames = 'MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize', 'LockoutBadCount',
'ResetLockoutCount', 'LockoutDuration', 'ClearTextPassword', 'RelaxMinimumPasswordLengthLimits', 'MaxTicketAge', 'MaxRenewAge', 'MaxServiceAge', 'MaxClockSkew', 'TicketValidateClient'
function Test-GpoDomainOnlySetting {
    param($Setting)
    ($Setting.source -eq 'secedit') -and ($Setting.path -match "^($script:GpoDomainOnlySections)$") -and ($Setting.path -eq 'Kerberos Policy' -or $Setting.name -in $script:GpoDomainOnlyNames)
}

# The key that identifies "the same setting" across GPOs and over time.
function Get-GpoSettingKey { param($Setting) ("{0}|{1}|{2}|{3}" -f $Setting.scope, $Setting.source, $Setting.path, $Setting.name).ToLowerInvariant() }
