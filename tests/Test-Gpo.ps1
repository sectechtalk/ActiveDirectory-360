<#
.SYNOPSIS
  Offline tests for the GPO module: parsers, YAML, precedence, diffs and the history repo. No AD, no network.
  Runs in Windows PowerShell 5.1 and PowerShell 7 with no test framework.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Gpo.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
foreach ($f in 'GpoYaml.ps1', 'GpoParsers.ps1', 'GpoPrecedence.ps1', 'GpoHistory.ps1') { . (Join-Path $root "gpo\$f") }

$script:pass = 0; $script:fail = 0; $script:current = ''
function Test { param([string]$Name, [scriptblock]$Body)
    $script:current = $Name
    try { & $Body; $script:pass++; Write-Host "  ok    $Name" -ForegroundColor Green }
    catch { $script:fail++; Write-Host "  FAIL  $Name : $($_.Exception.Message)" -ForegroundColor Red }
}
function Eq { param($Actual, $Expected, [string]$What = 'value') if ("$Actual" -ne "$Expected") { throw "$What expected [$Expected] got [$Actual]" } }
function True { param($Cond, [string]$What = 'condition') if (-not $Cond) { throw "$What was false" } }

Write-Host 'Syntax'
Test 'every .ps1 in the repo parses' {
    $bad = @()
    foreach ($f in Get-ChildItem -Path $root -Recurse -Filter *.ps1 | Where-Object { $_.FullName -notmatch '\\data\\|/data/' }) {
        $tokens = $null; $errs = $null
        [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
        foreach ($e in $errs) { $bad += "$($f.Name):$($e.Extent.StartLineNumber) $($e.Message)" }
    }
    if ($bad.Count) { throw ($bad -join ' | ') }
}

Write-Host 'YAML'
Test 'round-trips maps, lists and awkward strings' {
    $o = [ordered]@{
        name = "it's"; num = 5; neg = -3; big = 4294967296; t = $true; f = $false; n = $null
        digits = '0012'; yes = 'yes'; sid = '*S-1-5-32-544'; colon = 'a: b'; hash = '# not a comment'
        multi = "line1`nline2`ttab `"q`" \ back"; empty = @(); emptyMap = [ordered]@{}
        'key with space' = 'v'
        list = @('a', 1, $null, @('x', 'y'))
        maps = @([ordered]@{ a = 1; b = [ordered]@{ c = 'd' } }, [ordered]@{ single = 'one' }, [ordered]@{ l = @(1, 2) })
    }
    $y = ConvertTo-GpoYaml $o @('comment line')
    $r = ConvertFrom-GpoYaml $y
    Eq $r.name "it's" 'quote'; Eq $r.num 5; Eq $r.neg -3; Eq $r.big 4294967296; Eq $r.t $true; Eq $r.f $false; True ($null -eq $r.n) 'null'
    Eq $r.digits '0012'; True ($r.digits -is [string]) 'digits is string'; Eq $r.yes 'yes'; Eq $r.sid '*S-1-5-32-544'; Eq $r.colon 'a: b'; Eq $r.hash '# not a comment'
    Eq $r.multi "line1`nline2`ttab `"q`" \ back" 'escapes'
    Eq @($r.empty).Count 0 'empty list'; True ($r.emptyMap -is [Collections.IDictionary]) 'empty map'
    Eq $r['key with space'] 'v' 'quoted key'
    Eq @($r.list).Count 4 'list count'; Eq $r.list[0] 'a'; Eq $r.list[1] 1; True ($null -eq $r.list[2]) 'null item'; Eq ($r.list[3] -join ',') 'x,y' 'nested list'
    Eq @($r.maps).Count 3 'list of maps'; Eq $r.maps[0].a 1; Eq $r.maps[0].b.c 'd'; Eq $r.maps[1].single 'one' 'single-key map stays a map'; Eq ($r.maps[2].l -join ',') '1,2'
}
Test 'pscustomobject input and a one-entry settings list' {
    $y = ConvertTo-GpoYaml ([pscustomobject]@{ settings = @([ordered]@{ scope = 'computer'; source = 'secedit'; path = 'System Access'; name = 'MinimumPasswordLength'; value = '14'; type = 'value' }) })
    $r = ConvertFrom-GpoYaml $y
    Eq @($r.settings).Count 1; Eq $r.settings[0].value '14'; Eq $r.settings[0].path 'System Access'
}
Test 'security catalog loads' {
    $c = Read-GpoYamlFile (Join-Path $root 'gpo\catalog\security-settings.yaml')
    Eq $c.secedit['System Access']['MinimumPasswordLength'].displayName 'Minimum password length'
    True ($c.secedit['Privilege Rights'].Count -gt 40) 'privilege rights'
}

Write-Host 'Parsers'
function New-PolBytes { param($Entries)
    $ms = New-Object IO.MemoryStream; $u = [Text.Encoding]::Unicode
    $w = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg')); & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $Entries) {
        & $w $u.GetBytes('['); & $w $u.GetBytes("$($e.k)`0"); & $w $u.GetBytes(';'); & $w $u.GetBytes("$($e.v)`0"); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.t)); & $w $u.GetBytes(';'); & $w ([BitConverter]::GetBytes([uint32]$e.d.Length)); & $w $u.GetBytes(';'); & $w ([byte[]]$e.d); & $w $u.GetBytes(']')
    }
    , $ms.ToArray()
}
Test 'Registry.pol: DWORD, string, multi-string and delete directive' {
    $b = New-PolBytes @(
        @{ k = 'Software\Policies\Microsoft\Windows\System'; v = 'UserPolicyMode'; t = 4; d = [BitConverter]::GetBytes([uint32]2) }
        @{ k = 'Software\Policies\Test'; v = 'Name'; t = 1; d = [Text.Encoding]::Unicode.GetBytes("hello`0") }
        @{ k = 'Software\Policies\Test'; v = 'Multi'; t = 7; d = [Text.Encoding]::Unicode.GetBytes("a`0b`0`0") }
        @{ k = 'Software\Policies\Test'; v = '**del.Old'; t = 1; d = [Text.Encoding]::Unicode.GetBytes(" `0") }
    )
    $s = ConvertFrom-GpoRegistryPol $b 'computer'
    Eq $s.Count 4
    Eq $s[0].path 'HKLM\Software\Policies\Microsoft\Windows\System'; Eq $s[0].name 'UserPolicyMode'; Eq $s[0].value '2'; Eq $s[0].type 'REG_DWORD'; Eq $s[0].source 'registry.pol/machine'
    Eq $s[1].value 'hello'; Eq $s[2].value 'a | b'; Eq $s[3].name 'Old'; Eq $s[3].type 'directive:delete'
    $u = ConvertFrom-GpoRegistryPol $b 'user'
    Eq $u[0].path 'HKCU\Software\Policies\Microsoft\Windows\System'; Eq $u[0].source 'registry.pol/user'
}
Test 'GptTmpl.inf: every section kind' {
    $inf = @'
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 14
NewAdministratorName = "Admin2"
[Event Audit]
AuditAccountLogon = 3
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1105
[Registry Values]
MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
[Group Membership]
*S-1-5-32-544__Members = *S-1-5-21-1-2-3-512
[Service General Setting]
"Spooler",4,""
[Version]
signature="$CHICAGO$"
'@
    $s = ConvertFrom-GpoSecurityTemplate $inf @{ 'S-1-5-32-544' = 'BUILTIN\Administrators'; 'S-1-5-21-1-2-3-1105' = 'CONTOSO\adm-alex'; 'S-1-5-21-1-2-3-512' = 'CONTOSO\Domain Admins' }
    $byName = @{}; foreach ($x in $s) { $byName[$x.name] = $x }
    Eq $byName['MinimumPasswordLength'].value '14'; Eq $byName['MinimumPasswordLength'].path 'System Access'
    Eq $byName['NewAdministratorName'].value 'Admin2'
    Eq $byName['AuditAccountLogon'].value '3'; Eq $byName['AuditAccountLogon'].display 'Success and Failure'
    Eq $byName['SeDebugPrivilege'].value '*S-1-5-32-544, *S-1-5-21-1-2-3-1105'; Eq $byName['SeDebugPrivilege'].display 'BUILTIN\Administrators, CONTOSO\adm-alex'
    Eq $byName['MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel'].value '5'; Eq $byName['MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel'].type 'REG_DWORD'
    Eq $byName['*S-1-5-32-544__Members'].display 'BUILTIN\Administrators__Members = CONTOSO\Domain Admins'
    Eq $byName['Spooler'].display 'start=Disabled; acl='
    True (-not $byName.ContainsKey('signature')) 'Version section skipped'
}
Test 'audit.csv' {
    $csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value`n,System,Audit Directory Service Changes,{0cce923c-69ae-11d9-bed3-505054503030},Success,,1`n,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3"
    $s = ConvertFrom-GpoAuditCsv $csv
    Eq $s.Count 2; Eq $s[0].name 'Audit Directory Service Changes'; Eq $s[0].value 'Success'; Eq $s[0].path 'Advanced Audit\System'; Eq $s[1].value 'Success and Failure'
}
Test 'gPLink order and flags' {
    $l = ConvertFrom-GpoLink '[LDAP://cn={AAAAAAAA-0000-0000-0000-000000000001},cn=policies,cn=system,DC=contoso,DC=example;0][LDAP://cn={AAAAAAAA-0000-0000-0000-000000000002},cn=policies,cn=system,DC=contoso,DC=example;2][LDAP://cn={aaaaaaaa-0000-0000-0000-000000000003},cn=policies,cn=system,DC=contoso,DC=example;1]'
    Eq $l.Count 3
    Eq $l[0].gpo '{AAAAAAAA-0000-0000-0000-000000000003}' 'last entry is order 1'; Eq $l[0].order 1; Eq $l[0].enabled $false
    Eq $l[1].enforced $true; Eq $l[2].order 3; Eq $l[2].enabled $true; Eq $l[2].enforced $false
    Eq (ConvertFrom-GpoLink '').Count 0 'empty'
}
Test 'WMI filter queries, GPO version and CSE names' {
    $q = ConvertFrom-GpoWmiQueries '1;3;10;66;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2";'
    Eq $q.Count 1; Eq $q[0].namespace 'root\CIMv2'; Eq $q[0].query 'SELECT * FROM Win32_OperatingSystem WHERE ProductType = "2"'
    $v = ConvertFrom-GpoVersion 196611; Eq $v.user 3; Eq $v.computer 3
    $e = ConvertFrom-GpoExtensionNames '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
    Eq $e.Count 2; Eq $e[0].name 'Administrative Templates'; Eq $e[1].name 'Security'
    Eq (ConvertFrom-GpoWqlFilterRef '[contoso.example;{11111111-2222-3333-4444-555555555555};0]') '{11111111-2222-3333-4444-555555555555}'
}
Test 'Preferences: cpassword is never stored' {
    # Microsoft's published example cpassword (MS14-025), built at run time so secret scanners don't flag the file.
    $cp = -join @('j1Uyj3Vx8TY9', 'LtLZil2uAuZkFQA', '/4latT76ZwgdHdhw')
    $x = '<?xml version="1.0"?><Groups clsid="{1}"><User clsid="{2}" name="svc" uid="{U1}" changed="2026-01-01"><Properties action="U" userName="svc" cpassword="' + $cp + '"/></User></Groups>'
    $s = ConvertFrom-GpoPreferenceXml $x 'computer' 'Groups'
    Eq $s.Count 1; Eq $s[0].type 'preference:secret'; True ($s[0].value -notmatch 'j1Uyj3') 'secret removed'; Eq $s[0].uid '{U1}'; Eq $s[0].name 'svc'
}
Test 'scripts.ini' {
    $s = ConvertFrom-GpoScriptsIni "[Startup]`n0CmdLine=setup.cmd`n0Parameters=/quiet`n1CmdLine=b.ps1`n1Parameters=" 'computer'
    Eq $s.Count 2; Eq $s[0].value 'setup.cmd /quiet'; Eq $s[0].path 'Startup'; Eq $s[1].name '1'
}

Write-Host 'Precedence'
$D = 'DC=contoso,DC=example'
function New-TestGpo { param([string]$Id, [string]$Name, $Settings = @(), [switch]$ComputerOff, [switch]$UserOff, $Acl, [string]$Wmi)
    if (-not $Acl) { $Acl = @([ordered]@{ sid = 'S-1-5-11'; name = 'NT AUTHORITY\Authenticated Users'; access = 'allow'; applyGroupPolicy = $true; read = $true }) }
    [ordered]@{ guid = $Id; name = $Name; computerEnabled = -not $ComputerOff; userEnabled = -not $UserOff; acl = $Acl; wmiFilter = $Wmi; settings = @($Settings); versionNumber = 1; dn = "CN=$Id,CN=Policies,CN=System,$D" }
}
function S { param([string]$Name, $Value, [string]$Scope = 'computer', [string]$Source = 'registry.pol/machine', [string]$Path = 'HKLM\Software\Policies\Test')
    New-GpoSetting $Scope $Source $Path $Name $Value 'REG_DWORD'
}
function L { param([string]$Gpo, [int]$Order, [switch]$Enforced, [switch]$Disabled) [ordered]@{ gpo = $Gpo; gpoDn = "cn=$Gpo"; order = $Order; enabled = -not $Disabled; enforced = [bool]$Enforced } }
function New-TestState { param($Gpos, $Soms) $h = @{}; foreach ($g in $Gpos) { $h[$g.guid] = $g }; [ordered]@{ meta = @{}; gpos = $h; soms = @($Soms); wmiFilters = @{ '{W}' = [ordered]@{ id = '{W}'; name = 'Servers only' } } } }

Test 'OU GPO beats domain GPO; link order 1 wins inside a container' {
    $st = New-TestState @(
        (New-TestGpo 'A' 'Domain A' @(S X 1)), (New-TestGpo 'B' 'OU B' @(S X 2)), (New-TestGpo 'C' 'OU C' @(S X 3; S Y 9))
    ) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @(L A 1) }
        [ordered]@{ dn = "OU=Servers,$D"; type = 'ou'; name = 'Servers'; blockInheritance = $false; links = @((L B 1), (L C 2)) }
    )
    $r = Resolve-GpoPrecedence -State $st -TargetDn "CN=SRV1,OU=Servers,$D"
    Eq (($r.applied | ForEach-Object { $_.name }) -join ',') 'OU B,OU C,Domain A' 'GPMC order'
    $x = $r.settings | Where-Object name -eq 'X'
    Eq $x.value 2; Eq $x.winner.name 'OU B'; Eq @($x.contributors).Count 3
    Eq (($x.contributors | ForEach-Object { $_.precedence }) -join ',') '1,2,3'
    Eq ($r.settings | Where-Object name -eq 'Y').winner.name 'OU C'
}
Test 'Block Inheritance drops non-enforced parents; enforced still applies and wins' {
    $st = New-TestState @(
        (New-TestGpo 'A' 'Domain A' @(S X 1)), (New-TestGpo 'E' 'Domain Enforced' @(S Z 1)), (New-TestGpo 'B' 'OU B' @(S X 2; S Z 2))
    ) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @((L A 1), (L E 2 -Enforced)) }
        [ordered]@{ dn = "OU=Servers,$D"; type = 'ou'; name = 'Servers'; blockInheritance = $true; links = @(L B 1) }
    )
    $r = Resolve-GpoPrecedence -State $st -TargetDn "OU=Servers,$D"
    Eq (($r.applied | ForEach-Object { $_.name }) -join ',') 'Domain Enforced,OU B'
    True (@($r.excluded | Where-Object { $_.name -eq 'Domain A' -and $_.reason -like 'Blocked by Block Inheritance*' }).Count) 'A blocked'
    Eq ($r.settings | Where-Object name -eq 'Z').winner.name 'Domain Enforced'
    Eq ($r.settings | Where-Object name -eq 'X').winner.name 'OU B'
}
Test 'enforced higher in the tree beats enforced lower' {
    $st = New-TestState @((New-TestGpo 'A' 'Domain E' @(S X 1)), (New-TestGpo 'B' 'OU E' @(S X 2))) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @(L A 1 -Enforced) }
        [ordered]@{ dn = "OU=Servers,$D"; type = 'ou'; name = 'Servers'; blockInheritance = $false; links = @(L B 1 -Enforced) }
    )
    $r = Resolve-GpoPrecedence -State $st -TargetDn "OU=Servers,$D"
    Eq ($r.settings | Where-Object name -eq 'X').winner.name 'Domain E'
}
Test 'site links apply first; domain Block Inheritance drops them' {
    $site = "CN=HQ,CN=Sites,CN=Configuration,$D"
    $soms = @(
        [ordered]@{ dn = $site; type = 'site'; name = 'HQ'; blockInheritance = $false; links = @(L S1 1) }
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @(L A 1) }
    )
    $st = New-TestState @((New-TestGpo 'S1' 'Site GPO' @(S X 5)), (New-TestGpo 'A' 'Domain A' @(S Y 1))) $soms
    $r = Resolve-GpoPrecedence -State $st -TargetDn $D -Site 'HQ'
    Eq (($r.applied | ForEach-Object { $_.name }) -join ',') 'Domain A,Site GPO'
    $soms[1].blockInheritance = $true
    $r2 = Resolve-GpoPrecedence -State $st -TargetDn $D -Site 'HQ'
    Eq (($r2.applied | ForEach-Object { $_.name }) -join ',') 'Domain A'
}
Test 'disabled link and disabled computer half are skipped' {
    $st = New-TestState @((New-TestGpo 'A' 'Off link' @(S X 1)), (New-TestGpo 'B' 'Computer off' @(S X 2) -ComputerOff), (New-TestGpo 'C' 'On' @(S X 3))) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @((L A 1 -Disabled), (L B 2), (L C 3)) }
    )
    $r = Resolve-GpoPrecedence -State $st -TargetDn $D
    Eq (($r.applied | ForEach-Object { $_.name }) -join ',') 'On'
    Eq @($r.excluded).Count 2
}
Test 'security filtering with a real token: allow, missing, deny' {
    $grp = 'S-1-5-21-1-2-3-5000'
    $aclGroup = @([ordered]@{ sid = $grp; name = 'CONTOSO\Servers'; access = 'allow'; applyGroupPolicy = $true; read = $true }, [ordered]@{ sid = 'S-1-5-11'; name = 'AU'; access = 'allow'; applyGroupPolicy = $false; read = $true })
    $aclDeny = @([ordered]@{ sid = 'S-1-5-11'; name = 'AU'; access = 'allow'; applyGroupPolicy = $true; read = $true }, [ordered]@{ sid = $grp; name = 'CONTOSO\Servers'; access = 'deny'; applyGroupPolicy = $true; read = $false })
    $st = New-TestState @((New-TestGpo 'A' 'Group only' @(S X 1) -Acl $aclGroup), (New-TestGpo 'B' 'Denied' @(S Y 1) -Acl $aclDeny)) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @((L A 1), (L B 2)) }
    )
    $member = Resolve-GpoPrecedence -State $st -TargetDn $D -PrincipalSids @('S-1-1-0', 'S-1-5-11', $grp)
    Eq (($member.applied | ForEach-Object { $_.name }) -join ',') 'Group only'
    $other = Resolve-GpoPrecedence -State $st -TargetDn $D -PrincipalSids @('S-1-1-0', 'S-1-5-11')
    Eq (($other.applied | ForEach-Object { $_.name }) -join ',') 'Denied'
    $none = Resolve-GpoPrecedence -State $st -TargetDn $D
    Eq @($none.applied).Count 2 'no principal keeps both'
    True (($none.applied | Where-Object name -eq 'Group only').conditional) 'conditional without principal'
}
Test 'WMI filter marks the GPO conditional' {
    $st = New-TestState @((New-TestGpo 'A' 'Filtered' @(S X 1) -Wmi '{W}')) @([ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @(L A 1) })
    $r = Resolve-GpoPrecedence -State $st -TargetDn $D
    True $r.applied[0].conditional 'conditional'; True ($r.applied[0].notes -join ' ' -like "*Servers only*") 'filter named'
}
Test 'a GPO linked twice in the chain applies once, at the higher-precedence link' {
    $st = New-TestState @((New-TestGpo 'A' 'Twice' @(S X 1)), (New-TestGpo 'B' 'Middle' @(S X 2))) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @(L A 1) }
        [ordered]@{ dn = "OU=Servers,$D"; type = 'ou'; name = 'Servers'; blockInheritance = $false; links = @((L B 2), (L A 1)) }
    )
    $r = Resolve-GpoPrecedence -State $st -TargetDn "OU=Servers,$D"
    Eq (($r.applied | ForEach-Object { $_.name }) -join ',') 'Twice,Middle'
}
Test 'loopback replace and merge' {
    $userOu = "OU=Users,$D"; $kioskOu = "OU=Kiosks,$D"
    $loopRep = New-GpoSetting computer 'registry.pol/machine' 'HKLM\Software\Policies\Microsoft\Windows\System' 'UserPolicyMode' 2 'REG_DWORD'
    $mk = { param($mode)
        $lp = New-GpoSetting computer 'registry.pol/machine' 'HKLM\Software\Policies\Microsoft\Windows\System' 'UserPolicyMode' $mode 'REG_DWORD'
        New-TestState @(
            (New-TestGpo 'U' 'User GPO' @(S W 1 user 'registry.pol/user' 'HKCU\Software\Policies\T'; S V 1 user 'registry.pol/user' 'HKCU\Software\Policies\T')),
            (New-TestGpo 'K' 'Kiosk GPO' @($lp; S W 2 user 'registry.pol/user' 'HKCU\Software\Policies\T'))
        ) @(
            [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @() }
            [ordered]@{ dn = $userOu; type = 'ou'; name = 'Users'; blockInheritance = $false; links = @(L U 1) }
            [ordered]@{ dn = $kioskOu; type = 'ou'; name = 'Kiosks'; blockInheritance = $false; links = @(L K 1) }
        )
    }
    $rep = Resolve-GpoPrecedence -State (& $mk 2) -TargetDn "CN=bob,$userOu" -Scope user -LoopbackComputerDn "CN=K1,$kioskOu"
    Eq $rep.loopback 'replace'; Eq (($rep.applied | ForEach-Object { $_.name }) -join ',') 'Kiosk GPO'
    True (-not ($rep.settings | Where-Object name -eq 'V')) 'user GPO gone in replace'
    $mer = Resolve-GpoPrecedence -State (& $mk 1) -TargetDn "CN=bob,$userOu" -Scope user -LoopbackComputerDn "CN=K1,$kioskOu"
    Eq $mer.loopback 'merge'; Eq (($mer.applied | ForEach-Object { $_.name }) -join ',') 'Kiosk GPO,User GPO'
    Eq ($mer.settings | Where-Object name -eq 'W').winner.name 'Kiosk GPO'; Eq ($mer.settings | Where-Object name -eq 'V').winner.name 'User GPO'
}
Test 'password policy from an OU GPO gets the domain-only note' {
    $pw = New-GpoSetting computer secedit 'System Access' 'MinimumPasswordLength' 8 'value'
    $st = New-TestState @((New-TestGpo 'B' 'OU PW' @($pw))) @(
        [ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @() }
        [ordered]@{ dn = "OU=Servers,$D"; type = 'ou'; name = 'Servers'; blockInheritance = $false; links = @(L B 1) }
    )
    $r = Resolve-GpoPrecedence -State $st -TargetDn "OU=Servers,$D"
    True (($r.settings[0].notes -join ' ') -like '*only from GPOs linked at the domain*') 'note'
}
Test 'Compare-GpoResolution and Compare-GpoState' {
    $soms = @([ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @((L A 1)) })
    $old = New-TestState @((New-TestGpo 'A' 'A' @(S X 1; S Y 1))) $soms
    $newA = New-TestGpo 'A' 'A' @(S X 2; S Z 1); $newA.versionNumber = 2
    $soms2 = @([ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $true; links = @((L A 1)) })
    $new = New-TestState @($newA) $soms2
    $c = Compare-GpoResolution (Resolve-GpoPrecedence -State $old -TargetDn $D) (Resolve-GpoPrecedence -State $new -TargetDn $D)
    Eq (($c.settings | ForEach-Object { "$($_.change):$($_.name)" }) -join ',') 'changed:X,removed:Y,added:Z'
    $d = Compare-GpoState $old $new
    $gc = $d | Where-Object kind -eq 'gpo-changed'
    Eq @($gc.settings).Count 3; True ($gc.fields -contains 'version') 'version'
    True (@($d | Where-Object kind -eq 'links-changed').Count -eq 1) 'block inheritance change seen'
    Eq @(Compare-GpoState $new $new).Count 0 'no change'
    Eq ((Compare-GpoState $null $new) | Where-Object kind -eq 'gpo-created').name 'A'
}

Write-Host 'History repo'
if (Test-GpoGit) {
    Test 'snapshot, commit with author, point-in-time load and per-setting history' {
        $repo = Join-Path ([IO.Path]::GetTempPath()) ("ad360-gpo-test-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            $soms = @([ordered]@{ dn = $D; type = 'domain'; name = 'contoso'; blockInheritance = $false; links = @((L '{A}' 1)) })
            $s1 = New-TestState @((New-TestGpo '{A}' 'Pol A' @(S X 1))) $soms
            $s1.meta = [ordered]@{ dnsDomain = 'contoso.example'; netbios = 'CONTOSO'; domainDn = $D; configDn = "CN=Configuration,$D"; dc = 'dc01.contoso.example'; usn = 100 }
            $c1 = Save-GpoSnapshot -State $s1 -Repo $repo -Changes @() -Initial
            True ($c1 -match '^[0-9a-f]{40}$') 'first commit'
            Start-Sleep -Seconds 1
            $s2 = New-TestState @((New-TestGpo '{A}' 'Pol A' @(S X 7))) $soms
            $s2.meta = $s1.meta
            $s2.gpos['{A}'].versionNumber = 2
            $ch = @(Compare-GpoState $s1 $s2)
            $ch[0].by = 'CONTOSO\adm-alex'; $ch[0].at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $ch[0].dc = 'dc01.contoso.example'
            $c2 = Save-GpoSnapshot -State $s2 -Repo $repo -Changes $ch
            True ($c2 -and $c2 -ne $c1) 'second commit'
            Eq (Save-GpoSnapshot -State $s2 -Repo $repo -Changes @()) '' 'no change, no commit'
            Eq @(Invoke-GpoGit $repo @('show', '-s', '--format=%an', $c2))[0] 'CONTOSO\adm-alex' 'author is the changer'
            True (@(Invoke-GpoGit $repo @('show', '-s', '--format=%B', $c2)) -join "`n" -match 'Changed-By: CONTOSO\\adm-alex') 'trailer'
            $past = Get-GpoStateAt $repo $c1
            Eq ($past.gpos['{A}'].settings | Where-Object name -eq 'X').value 1 'past value'
            Eq $past.soms[0].links[0].gpo '{A}'
            $now = Get-GpoStateAt $repo $c2
            $cmp = Compare-GpoResolution (Resolve-GpoPrecedence -State $past -TargetDn $D) (Resolve-GpoPrecedence -State $now -TargetDn $D)
            Eq $cmp.settings[0].old 1; Eq $cmp.settings[0].new 7
            $key = Get-GpoSettingKey (S X 7)
            $h = @(Get-GpoSettingHistory -Repo $repo -Guid '{A}' -Key $key -From $c1 -To $c2)
            Eq @($h).Count 1; Eq $h[0].by 'CONTOSO\adm-alex'; Eq $h[0].old 1; Eq $h[0].new 7
            Eq (Resolve-GpoHistoryCommit $repo $c1.Substring(0, 10)) $c1 'short hash'
            Eq (Resolve-GpoHistoryCommit $repo (Get-Date).AddMinutes(5).ToString('s')) $c2 'by date'
        } finally { if (Test-Path $repo) { Remove-Item $repo -Recurse -Force -ErrorAction SilentlyContinue } }
    }
} else { Write-Host '  skip  git not installed' -ForegroundColor Yellow }

Write-Host ''
Write-Host ("{0} passed, {1} failed" -f $script:pass, $script:fail) -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
if ($script:fail) { exit 1 }
