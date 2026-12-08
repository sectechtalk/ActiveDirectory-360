# Minimal YAML writer and reader for ad360's GPO history files. No modules; Windows PowerShell 5.1 and 7.
# It writes and reads one subset of YAML, enough for the history repo:
#   - mappings (ordered), sequences, and scalars (single-quoted strings, double-quoted strings with escapes,
#     integers, true/false, ~ for null, [] and {} for empty collections).
# Strings are always quoted, so values such as 'yes', '0012' or 'S-1-5-32-544' round-trip unchanged.
# Strings that hold a line break or a control character are double-quoted with \n, \r, \t, \\ and \" escapes.
# The per-setting entries use the same keys as the ADMIN01 baseline files (source, path, name, value, type),
# so a baseline YAML and a GPO settings YAML can be compared line for line.

Set-StrictMode -Off

function ConvertTo-GpoYamlScalar {
    param($Value)
    if ($null -eq $Value) { return '~' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [uint32] -or $Value -is [uint16] -or $Value -is [byte]) { return ([string]$Value) }
    if ($Value -is [uint64]) { return ([string]$Value) }
    if ($Value -is [datetime]) { $Value = $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $s = [string]$Value
    if ($s -match '[\x00-\x1f\x7f]') {
        $sb = New-Object Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $s.ToCharArray()) {
            switch ([int]$ch) {
                92 { [void]$sb.Append('\\') }
                34 { [void]$sb.Append('\"') }
                10 { [void]$sb.Append('\n') }
                13 { [void]$sb.Append('\r') }
                9 { [void]$sb.Append('\t') }
                default { if ([int]$ch -lt 32 -or [int]$ch -eq 127) { [void]$sb.Append(('\u{0:x4}' -f [int]$ch)) } else { [void]$sb.Append($ch) } }
            }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    "'" + $s.Replace("'", "''") + "'"
}

function ConvertTo-GpoYamlKey {
    param([string]$Key)
    if ($Key -match '^[A-Za-z0-9_][A-Za-z0-9_.\-]*$') { $Key } else { "'" + $Key.Replace("'", "''") + "'" }
}

function Test-GpoYamlMap { param($V) ($null -ne $V) -and (($V -is [Collections.IDictionary]) -or ($V.PSObject.BaseObject -is [Management.Automation.PSCustomObject])) }
# Returns one list of @(key, value) pairs (never unrolled, so a single pair stays a pair).
function Get-GpoYamlPairs {
    param($V)
    $list = New-Object Collections.ArrayList
    if ($V -is [Collections.IDictionary]) { foreach ($k in $V.Keys) { [void]$list.Add(@([string]$k, $V[$k])) } }
    else { foreach ($p in $V.PSObject.Properties) { [void]$list.Add(@($p.Name, $p.Value)) } }
    , $list
}
function Test-GpoYamlList { param($V) ($V -is [Array]) -or ($V -is [Collections.IList] -and -not ($V -is [string])) }

function Write-GpoYamlNode {
    param($Node, [int]$Indent, [Text.StringBuilder]$Sb)
    $pad = ' ' * $Indent
    if (Test-GpoYamlMap $Node) {
        $pairs = Get-GpoYamlPairs $Node
        foreach ($pair in $pairs) {
            $k = ConvertTo-GpoYamlKey $pair[0]; $v = $pair[1]
            if ((Test-GpoYamlMap $v) -and (Get-GpoYamlPairs $v).Count) { [void]$Sb.Append("$pad${k}:`n"); Write-GpoYamlNode $v ($Indent + 2) $Sb }
            elseif (Test-GpoYamlMap $v) { [void]$Sb.Append("$pad${k}: {}`n") }
            elseif ((Test-GpoYamlList $v) -and @($v).Count) { [void]$Sb.Append("$pad${k}:`n"); Write-GpoYamlNode $v ($Indent + 2) $Sb }
            elseif (Test-GpoYamlList $v) { [void]$Sb.Append("$pad${k}: []`n") }
            else { [void]$Sb.Append("$pad${k}: $(ConvertTo-GpoYamlScalar $v)`n") }
        }
    } elseif (Test-GpoYamlList $Node) {
        foreach ($item in $Node) {
            if ((Test-GpoYamlMap $item) -and (Get-GpoYamlPairs $item).Count) {
                # First pair goes on the dash line, the rest are indented under it.
                $sub = New-Object Text.StringBuilder
                Write-GpoYamlNode $item ($Indent + 2) $sub
                $text = $sub.ToString()
                [void]$Sb.Append($pad + '- ' + $text.Substring($Indent + 2))
            } elseif (Test-GpoYamlMap $item) { [void]$Sb.Append("$pad- {}`n") }
            elseif ((Test-GpoYamlList $item) -and @($item).Count) { [void]$Sb.Append("$pad-`n"); Write-GpoYamlNode $item ($Indent + 2) $Sb }
            elseif (Test-GpoYamlList $item) { [void]$Sb.Append("$pad- []`n") }
            else { [void]$Sb.Append("$pad- $(ConvertTo-GpoYamlScalar $item)`n") }
        }
    } else {
        [void]$Sb.Append("$pad$(ConvertTo-GpoYamlScalar $Node)`n")
    }
}

function ConvertTo-GpoYaml {
    param($InputObject, [string[]]$Comment)
    $sb = New-Object Text.StringBuilder
    foreach ($c in $Comment) { [void]$sb.Append("# $c`n") }
    Write-GpoYamlNode $InputObject 0 $sb
    $sb.ToString()
}

function Write-GpoYamlFile {
    param([string]$Path, $InputObject, [string[]]$Comment)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText($Path, (ConvertTo-GpoYaml $InputObject $Comment), (New-Object Text.UTF8Encoding $false))
}

# ---------------- reader ----------------
function ConvertFrom-GpoYamlScalar {
    param([string]$Text)
    $t = $Text.Trim()
    if ($t -eq '~' -or $t -eq 'null' -or $t -eq '') { return $null }
    if ($t -eq 'true') { return $true }
    if ($t -eq 'false') { return $false }
    if ($t -eq '[]') { return , @() }
    if ($t -eq '{}') { return [ordered]@{} }
    if ($t.StartsWith("'")) {
        if (-not $t.EndsWith("'") -or $t.Length -lt 2) { throw "Unterminated string: $t" }
        return $t.Substring(1, $t.Length - 2).Replace("''", "'")
    }
    if ($t.StartsWith('"')) {
        if (-not $t.EndsWith('"') -or $t.Length -lt 2) { throw "Unterminated string: $t" }
        $body = $t.Substring(1, $t.Length - 2)
        $sb = New-Object Text.StringBuilder
        for ($i = 0; $i -lt $body.Length; $i++) {
            $ch = $body[$i]
            if ($ch -ne '\') { [void]$sb.Append($ch); continue }
            $i++; $e = $body[$i]
            switch -CaseSensitive ([string]$e) {
                'n' { [void]$sb.Append("`n") }
                'r' { [void]$sb.Append("`r") }
                't' { [void]$sb.Append("`t") }
                '\' { [void]$sb.Append('\') }
                '"' { [void]$sb.Append('"') }
                'u' { [void]$sb.Append([char][Convert]::ToInt32($body.Substring($i + 1, 4), 16)); $i += 4 }
                default { [void]$sb.Append($e) }
            }
        }
        return $sb.ToString()
    }
    if ($t -match '^-?\d+$') { $n = [long]$t; if ($n -ge [int]::MinValue -and $n -le [int]::MaxValue) { return [int]$n } else { return $n } }
    $t
}

# Split "key: rest" where key may be quoted. Returns $null when the text is not a mapping line.
function Split-GpoYamlKey {
    param([string]$Text)
    if ($Text.StartsWith("'")) {
        $i = 1
        while ($i -lt $Text.Length) {
            if ($Text[$i] -eq "'") { if ($i + 1 -lt $Text.Length -and $Text[$i + 1] -eq "'") { $i += 2; continue } else { break } }
            $i++
        }
        if ($i + 1 -lt $Text.Length -and $Text[$i + 1] -eq ':') {
            return , @($Text.Substring(1, $i - 1).Replace("''", "'"), $Text.Substring($i + 2).Trim())
        }
        return $null
    }
    if ($Text -match '^([A-Za-z0-9_][A-Za-z0-9_.\-]*):(\s(.*))?$') { return , @($Matches[1], "$($Matches[3])".Trim()) }
    $null
}

function ConvertFrom-GpoYaml {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Yaml)
    $lines = New-Object Collections.ArrayList
    foreach ($raw in ($Yaml -split "`r?`n")) {
        if ($raw -match '^\s*$' -or $raw -match '^\s*#') { continue }
        $ind = $raw.Length - $raw.TrimStart(' ').Length
        [void]$lines.Add([pscustomobject]@{ indent = $ind; text = $raw.Substring($ind).TrimEnd() })
    }
    if (-not $lines.Count) { return $null }
    $pos = [ref]0
    Read-GpoYamlBlock $lines $pos $lines[0].indent
}

function Read-GpoYamlBlock {
    param($Lines, [ref]$Pos, [int]$Indent)
    $first = $Lines[$Pos.Value]
    if ($first.text -eq '-' -or $first.text.StartsWith('- ')) {
        $list = New-Object Collections.ArrayList
        while ($Pos.Value -lt $Lines.Count -and $Lines[$Pos.Value].indent -eq $Indent -and ($Lines[$Pos.Value].text -eq '-' -or $Lines[$Pos.Value].text.StartsWith('- '))) {
            $line = $Lines[$Pos.Value]
            $rest = if ($line.text -eq '-') { '' } else { $line.text.Substring(2) }
            if ($rest -eq '') {
                $Pos.Value++
                [void]$list.Add((Read-GpoYamlBlock $Lines $Pos $Lines[$Pos.Value].indent))
            } elseif ($null -ne (Split-GpoYamlKey $rest) -and -not ($rest.StartsWith('"'))) {
                # "- key: value" starts a mapping whose other keys sit at indent + 2.
                $Lines[$Pos.Value] = [pscustomobject]@{ indent = $Indent + 2; text = $rest }
                [void]$list.Add((Read-GpoYamlBlock $Lines $Pos ($Indent + 2)))
            } else {
                $v = ConvertFrom-GpoYamlScalar $rest
                [void]$list.Add($v)
                $Pos.Value++
            }
        }
        return , @($list.ToArray())
    }
    $map = [ordered]@{}
    while ($Pos.Value -lt $Lines.Count -and $Lines[$Pos.Value].indent -eq $Indent) {
        $line = $Lines[$Pos.Value]
        $kv = Split-GpoYamlKey $line.text
        if ($null -eq $kv) { throw "Line $($Pos.Value + 1): expected 'key: value', got '$($line.text)'" }
        $Pos.Value++
        if ($kv[1] -ne '') { $map[$kv[0]] = ConvertFrom-GpoYamlScalar $kv[1] }
        elseif ($Pos.Value -lt $Lines.Count -and $Lines[$Pos.Value].indent -gt $Indent) { $map[$kv[0]] = Read-GpoYamlBlock $Lines $Pos $Lines[$Pos.Value].indent }
        else { $map[$kv[0]] = $null }
    }
    $map
}

function Read-GpoYamlFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    ConvertFrom-GpoYaml ([IO.File]::ReadAllText($Path))
}
