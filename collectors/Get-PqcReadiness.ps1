<#
  Post-quantum readiness collector: writes data\pqc.json for the PQC readiness page and its Overview tile. Changes nothing.

  - DC readiness: each DC's OS build (remote registry) and the algorithm of its KDC certificate (published on the DC's
    computer object; otherwise read from the DC's LocalMachine\My store over remote registry).
  - Weak-algorithm certificate sign-ins:
      certificates: logon-capable certificates published on users and computers (userCertificate), plus
                    altSecurityIdentities certificate mappings;
      WHfB keys:    msDS-KeyCredentialLink (Windows Hello for Business, FIDO and device keys) with their key size;
      PKINIT:       certificate logons on each DC (Security event 4768, pre-auth type 16/17), when the DC's Security log
                    is readable over Remote Event Log RPC.
  "Weak" uses the NSA PP-26-4956 floor: RSA below 3072, ECC below P-384, SHA-1.
  No WinRM: LDAP, remote registry over SMB (445) and Remote Event Log RPC. Runs every config.hardening.refreshMinutes
  (15), with the same config.hardening.server / credentialFile as the Hardening collector for a machine outside the domain.
#>
[CmdletBinding()]
param([switch]$Force)
. "$PSScriptRoot\Common.ps1"
$root = Get-Ad360Root
. (Join-Path $root 'hardening\HardeningChecks.ps1')
$cfg = Get-Ad360Config
$refreshMin = if ($cfg.hardening -and $cfg.hardening.refreshMinutes) { [int]$cfg.hardening.refreshMinutes } else { 15 }
$days = if ($cfg.hardening -and $cfg.hardening.eventDays) { [int]$cfg.hardening.eventDays } else { 7 }
$existing = Join-Path (Get-Ad360DataDir) 'pqc.json'
if (-not $Force -and (Test-Path $existing) -and ((Get-Date) - (Get-Item $existing).LastWriteTime).TotalMinutes -lt $refreshMin) { return }

$server = if ($cfg.hardening -and $cfg.hardening.server) { [string]$cfg.hardening.server } else { $null }
$cred = if ($cfg.hardening -and $cfg.hardening.credentialFile) { Import-Clixml ([Environment]::ExpandEnvironmentVariables([string]$cfg.hardening.credentialFile)) } else { $null }
Set-AdhConnection -Server $server -Credential $cred

$errors = @(); $notes = @()
$rd = (Get-AdhLdapEntry -Dn 'RootDSE').Properties
$defNc = [string]$rd['defaultNamingContext'][0]; $cfgNc = [string]$rd['configurationNamingContext'][0]

$logonEkus = @{ '1.3.6.1.4.1.311.20.2.2' = 'Smart card logon'; '1.3.6.1.5.5.7.3.2' = 'Client authentication'; '1.3.6.1.5.2.3.4' = 'PKINIT client'; '2.5.29.37.0' = 'Any purpose' }
$kdcEkus = '1.3.6.1.5.2.3.5', '1.3.6.1.4.1.311.20.2.2'
function Test-Weak($c) { @($c.issues | Where-Object { $_ -notmatch '^expired|could not be parsed' }).Count -gt 0 }

# ---------------- DC readiness ----------------
# A certificate store blob in the registry is a list of properties: id (4 bytes), reserved (4), length (4), data. Id 32 is the certificate.
function Get-AdhStoreCerts {
    param([string]$ComputerName)
    $hk = Open-AdhRegistry $ComputerName
    try {
        $k = $hk.OpenSubKey('SOFTWARE\Microsoft\SystemCertificates\MY\Certificates'); if (-not $k) { return @() }
        foreach ($n in $k.GetSubKeyNames()) {
            $b = [byte[]](Get-AdhReg $hk "SOFTWARE\Microsoft\SystemCertificates\MY\Certificates\$n" 'Blob'); if (-not $b) { continue }
            $i = 0
            while ($i + 12 -le $b.Length) {
                $id = [BitConverter]::ToUInt32($b, $i); $len = [BitConverter]::ToUInt32($b, $i + 8)
                if ($id -eq 32) { $der = New-Object byte[] $len; [Array]::Copy($b, $i + 12, $der, 0, $len); , $der; break }
                $i += 12 + $len
            }
        }
    } finally { $hk.Close() }
}

$dcs = @()
foreach ($d in Find-AdhLdap -Base $defNc -Filter '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))' -Props dNSHostName, operatingSystem, userCertificate | Where-Object dNSHostName | Sort-Object dNSHostName) {
    $row = [ordered]@{ name = ($d.dNSHostName -split '\.')[0].ToUpperInvariant(); host = $d.dNSHostName; os = $d.operatingSystem; build = $null; ubr = $null; kdc = $null; kdcSource = $null; status = 'unknown'; reasons = @(); error = $null }
    try {
        $hk = Open-AdhRegistry $d.dNSHostName
        try { $cv = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $row.os = Get-AdhReg $hk $cv 'ProductName'; $row.build = [int]"$(Get-AdhReg $hk $cv 'CurrentBuild')"; $row.ubr = [int]"$(Get-AdhReg $hk $cv 'UBR')" } finally { $hk.Close() }
    } catch { $row.error = "remote registry: $($_.Exception.Message)" }
    $pick = {
        param($list, $src)
        # KDC Authentication / smart card logon EKU first; the v1 Domain Controller template only has client + server auth.
        $valid = @($list | Where-Object { $_ } | ForEach-Object { Get-AdhCertInfo $_ } | Where-Object { $_.notAfter -and $_.notAfter -gt (Get-Date) } | Sort-Object notAfter -Descending)
        $c = @($valid | Where-Object { @($_.ekus | Where-Object { $_ -in $kdcEkus }).Count }) | Select-Object -First 1
        if (-not $c) { $c = @($valid | Where-Object { $_.template -match 'Domain ?Controller|Kerberos' -or (@($_.ekus) -contains '1.3.6.1.5.5.7.3.1' -and @($_.ekus) -contains '1.3.6.1.5.5.7.3.2') }) | Select-Object -First 1 }
        if ($c) { $row.kdc = $c; $row.kdcSource = $src }
    }
    & $pick (Get-AdhCertList $d.userCertificate) 'published on the DC computer object'
    if (-not $row.kdc -and -not $row.error) { try { & $pick @(Get-AdhStoreCerts $d.dNSHostName) 'DC certificate store (remote registry)' } catch { $row.error = "certificate store: $($_.Exception.Message)" } }
    if ($row.build -and $row.build -lt 26100) { $row.reasons += "Windows Server build $($row.build): ML-DSA in AD CS and hybrid TLS need Windows Server 2025 (26100)" }
    if (-not $row.kdc) { $row.reasons += 'no valid KDC certificate found (PKINIT and smart card logon fail against this DC)' }
    elseif (Test-Weak $row.kdc) { $row.reasons += "KDC certificate: $(@($row.kdc.issues) -join '; ')" }
    $row.status = if ($row.error -and -not $row.build) { 'unknown' } elseif ($row.reasons.Count) { 'not-ready' } else { 'ready' }
    $dcs += [pscustomobject]$row
}

# ---------------- certificates and mappings on accounts ----------------
$certRows = @(); $mapRows = @(); $byThumb = @{}
$weakMap = @{ 'X509:<I>' = 'Issuer and Subject'; 'X509:<S>' = 'Subject only'; 'X509:<RFC822>' = 'E-mail (RFC822)' }
foreach ($o in Find-AdhLdap -Base $defNc -Filter '(|(&(objectCategory=person)(objectClass=user)(|(userCertificate=*)(altSecurityIdentities=*)))(&(objectCategory=computer)(userCertificate=*)))' -Props userCertificate, altSecurityIdentities, objectCategory) {
    $kind = if ("$($o.objectClass)" -eq 'computer') { 'computer' } else { 'user' }
    foreach ($b in Get-AdhCertList $o.userCertificate) {
        $c = Get-AdhCertInfo $b
        if ($c.thumbprint) { $byThumb[$c.thumbprint] = $c }
        if (-not $c.notAfter -or $c.notAfter -lt (Get-Date)) { continue }
        $use = if (-not $c.ekus) { 'Any purpose (no EKU)' } else { (@($c.ekus | ForEach-Object { $logonEkus[$_] } | Where-Object { $_ }) | Select-Object -Unique) -join ', ' }
        if (-not $use) { continue }
        if ($c.keyAlg -eq 'ML-DSA') { continue }
        $certRows += [pscustomobject]@{ account = $o.sAMAccountName; kind = $kind; use = $use; key = Format-AdhKey $c; sig = $c.sigAlg; template = $c.template; expires = $c.notAfter.ToString('yyyy-MM-dd'); weak = Test-Weak $c; issues = @($c.issues) }
    }
    foreach ($m in @($o.altSecurityIdentities | Where-Object { $_ -like 'X509:*' })) {
        $type = ($m -split '>')[0] + '>'
        $strength = if ($m -like 'X509:<SHA1-PUKEY>*') { 'strong, but SHA-1 based' } elseif ($weakMap[$type] -or $m -like 'X509:<I>*<S>*') { "weak ($(if ($m -like 'X509:<I>*<S>*') { 'Issuer and Subject' } else { $weakMap[$type] }))" } else { 'strong' }
        $mapRows += [pscustomobject]@{ account = $o.sAMAccountName; kind = $kind; mapping = $type; strength = $strength }
    }
}

# ---------------- msDS-KeyCredentialLink (WHfB, FIDO, device keys) ----------------
# DN-Binary "B:<hexchars>:<hex>:<dn>"; the blob is version 0x200 then entries of length (2), identifier (1), data. 3 = key material,
# 4 = key usage (1 NGC/WHfB, 7 FIDO, 8 file encryption), 9 = creation time. NGC key material is a BCRYPT_RSAKEY_BLOB ('RSA1', bit length).
function ConvertFrom-AdhKeyCredential {
    param([string]$Value)
    if ($Value -notmatch '^B:\d+:([0-9A-Fa-f]+):') { return $null }
    $h = $Matches[1]; $b = New-Object byte[] ($h.Length / 2); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) }
    $r = [ordered]@{ usage = 'unknown'; keyAlg = 'unknown'; bits = $null; created = $null }
    $i = 4
    while ($i + 3 -le $b.Length) {
        $len = [BitConverter]::ToUInt16($b, $i); $id = $b[$i + 2]; $s = $i + 3
        if ($s + $len -gt $b.Length) { break }
        switch ($id) {
            3 {
                if ($len -ge 8 -and [Text.Encoding]::ASCII.GetString($b, $s, 4) -eq 'RSA1') { $r.keyAlg = 'RSA'; $r.bits = [BitConverter]::ToUInt32($b, $s + 4) }
                elseif ($len -ge 8 -and [Text.Encoding]::ASCII.GetString($b, $s, 3) -eq 'ECS') { $r.keyAlg = 'ECC'; $r.bits = @{ 8 = 256; 16 = 384; 24 = 521 }[[int]([BitConverter]::ToUInt32($b, $s + 4))] }
                elseif ($b[$s] -eq 0x30) {
                    # DER SubjectPublicKeyInfo (device keys): size from the RSA modulus length.
                    $r.keyAlg = 'RSA'; $r.bits = @{ 270 = 2048; 294 = 2048; 398 = 3072; 422 = 3072; 526 = 4096; 550 = 4096 }[[int]$len]
                }
            }
            4 { $r.usage = @{ 1 = 'Windows Hello (NGC)'; 7 = 'FIDO'; 8 = 'File encryption' }[[int]$b[$s]]; if (-not $r.usage) { $r.usage = "usage $($b[$s])" } }
            9 { if ($len -eq 8) { try { $r.created = [DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($b, $s)).ToString('yyyy-MM-dd') } catch { } } }
        }
        $i = $s + $len
    }
    [pscustomobject]$r
}
$keyRows = @()
foreach ($o in Find-AdhLdap -Base $defNc -Filter '(msDS-KeyCredentialLink=*)' -Props 'msDS-KeyCredentialLink') {
    $kind = if ("$($o.objectClass)" -eq 'computer') { 'computer' } else { 'user' }
    foreach ($v in @($o.'msDS-KeyCredentialLink')) {
        $k = ConvertFrom-AdhKeyCredential ([string]$v); if (-not $k) { continue }
        # A computer's own NGC-usage key is its device key (registered by the machine), not a person's Windows Hello key.
        if ($kind -eq 'computer' -and $k.usage -in 'unknown', 'Windows Hello (NGC)') { $k.usage = 'Device key (computer)' }
        $weak = if ($k.keyAlg -eq 'unknown' -or -not $k.bits) { $null } else { ($k.keyAlg -eq 'RSA' -and $k.bits -lt $script:AdhRsaMin) -or ($k.keyAlg -eq 'ECC' -and $k.bits -lt 384) }
        $keyText = if ($k.keyAlg -ne 'unknown') { "$($k.keyAlg)$(if ($k.bits) { " $($k.bits)" })" } elseif ($k.usage -eq 'FIDO') { 'kept on the security key (not readable from AD)' } else { 'not readable' }
        $keyRows += [pscustomobject]@{ account = $o.sAMAccountName; kind = $kind; usage = $k.usage; key = $keyText; created = $k.created; weak = $weak }
    }
}

# ---------------- PKINIT logons on the DCs ----------------
$pkinit = @(); $pkinitNotes = @()
$ms = [int64]$days * 86400000
$xp = "*[System[(EventID=4768) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='PreAuthType']='16' or Data[@Name='PreAuthType']='17']]"
foreach ($d in $dcs) {
    try {
        $ev = @(Get-WinEvent -ComputerName $d.host -LogName Security -FilterXPath $xp -MaxEvents 500 -ErrorAction Stop)
    } catch {
        if ($_.Exception.Message -match 'No events') { $ev = @() } else { $pkinitNotes += "$($d.name): Security log not readable ($($_.Exception.Message)). Allow 'Remote Event Log Management' in the DC firewall to see PKINIT logons."; continue }
    }
    foreach ($e in $ev) {
        $x = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $x[[string]$n.Name] = [string]$n.'#text' }
        $pkinit += [pscustomobject]@{ dc = $d.name; account = $x['TargetUserName']; from = ($x['IpAddress'] -replace '^::ffff:', ''); issuer = $x['CertIssuerName']; thumb = ($x['CertThumbprint'] -replace '\s', '').ToUpperInvariant() }
    }
}
$pkinitRows = @($pkinit | Group-Object account, thumb | ForEach-Object {
        $f = $_.Group[0]; $c = if ($f.thumb) { $byThumb[$f.thumb] } else { $null }
        [pscustomobject]@{ account = $f.account; dcs = (@($_.Group | ForEach-Object dc | Select-Object -Unique) -join ', '); logons = $_.Count; issuer = $f.issuer
            key = if ($c) { Format-AdhKey $c } else { 'unknown (certificate not published in AD)' }; weak = if ($c) { Test-Weak $c } else { $null } }
    } | Sort-Object logons -Descending)
Disconnect-AdhSmb

# ---------------- findings ----------------
$findings = @()
$notReady = @($dcs | Where-Object status -eq 'not-ready')
if ($notReady.Count) { $findings += New-Ad360Finding -Severity warn -Area 'PQC readiness' -Title "$($notReady.Count) of $($dcs.Count) DC(s) not ready for post-quantum" -Detail (($notReady | ForEach-Object { "$($_.name): $($_.reasons -join '; ')" }) -join ' | ') }
$wc = @($certRows | Where-Object weak)
if ($wc.Count) { $findings += New-Ad360Finding -Severity warn -Area 'PQC readiness' -Title "$($wc.Count) logon certificate(s) on accounts use weak algorithms" -Detail ((@($wc | Select-Object -First 10 | ForEach-Object { "$($_.account) ($($_.key), $($_.sig))" })) -join '; ') }
$wm = @($mapRows | Where-Object { $_.strength -like 'weak*' })
if ($wm.Count) { $findings += New-Ad360Finding -Severity warn -Area 'PQC readiness' -Title "$($wm.Count) weak certificate mapping(s) in altSecurityIdentities" -Detail ((@($wm | Select-Object -First 10 | ForEach-Object { "$($_.account): $($_.strength)" })) -join '; ') }
$wk = @($keyRows | Where-Object { $_.weak -eq $true })
if ($wk.Count) { $findings += New-Ad360Finding -Severity info -Area 'PQC readiness' -Title "$($wk.Count) Windows Hello / device key(s) are below RSA $($script:AdhRsaMin)" -Detail 'Windows Hello for Business and device keys are RSA 2048 TPM keys with no post-quantum option yet; track them, nothing to change today.' }
$wp = @($pkinitRows | Where-Object weak)
if ($wp.Count) { $findings += New-Ad360Finding -Severity warn -Area 'PQC readiness' -Title "$($wp.Count) account(s) signed in with weak PKINIT certificates in the last $days days" -Detail ((@($wp | Select-Object -First 10 | ForEach-Object { "$($_.account) ($($_.key), $($_.logons) logons)" })) -join '; ') }

Write-Ad360Data -Name 'pqc' -Object ([pscustomobject]@{
        collectedAt = ConvertTo-Ad360Utc (Get-Date)
        eventDays = $days
        floor = "RSA $($script:AdhRsaMin)+, P-384+, SHA-256+ (NSA PP-26-4956)"
        deadlines = @([pscustomobject]@{ date = '2030-12-31'; what = 'Post-quantum key establishment (EO 14412, NSA)' }, [pscustomobject]@{ date = '2031-12-31'; what = 'Post-quantum digital signatures on high-value systems (EO 14412, NSA)' })
        dcs = @($dcs | ForEach-Object { [pscustomobject]@{ name = $_.name; host = $_.host; os = $_.os; build = $_.build; ubr = $_.ubr; status = $_.status; reasons = @($_.reasons); error = $_.error
                    kdc = if ($_.kdc) { [pscustomobject]@{ key = Format-AdhKey $_.kdc; sig = $_.kdc.sigAlg; template = $_.kdc.template; expires = $_.kdc.notAfter.ToString('yyyy-MM-dd'); source = $_.kdcSource } } else { $null } } })
        certificates = @($certRows | Sort-Object @{ e = { -not $_.weak } }, account)
        mappings = @($mapRows | Sort-Object strength, account)
        keys = @($keyRows | Sort-Object @{ e = { $_.weak -ne $true } }, account)
        pkinit = $pkinitRows
        pkinitNotes = $pkinitNotes
        errors = $errors
        notes = $notes
        findings = $findings
    })
