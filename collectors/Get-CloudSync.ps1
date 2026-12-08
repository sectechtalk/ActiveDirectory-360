# Entra Cloud Sync: local agent services, versions, event log and endpoint reachability, plus the cloud-side
# provisioning jobs (status, quarantine, errors, scope) read through Microsoft Graph synchronization APIs. Read-only.
#
# Graph auth (config.json -> cloudSync.graphMode):
#   delegated   : uses the Graph session already signed in in this process (Start-Ad360.ps1 -SignIn does that).
#   certificate : app-only with clientId + certificateThumbprint (unattended).
#   none        : skip the cloud side.

. "$PSScriptRoot\Common.ps1"
$ErrorActionPreference = 'Stop'
$cfg = Get-Ad360Config
$findings = New-Object System.Collections.ArrayList
$started = Get-Date
$tenant = $cfg.tenantId

# ---------- Local agent ----------
$agentDir = 'C:\Program Files\Microsoft Azure AD Connect Provisioning Agent'
$agentSvc = Get-Ad360ServiceInfo -Name 'AADConnectProvisioningAgent' -ExePath (Join-Path $agentDir 'AADConnectProvisioningAgent.exe')
$updaterSvc = Get-Ad360ServiceInfo -Name 'AzureADConnectAgentUpdater'
$local = [pscustomobject]@{ installed = [bool]$agentSvc.installed; services = @($agentSvc, $updaterSvc); events = @(); eventSummary = @(); endpoints = @(); traceDeniedCount = $null; traceFile = $null }

if ($agentSvc.installed) {
    foreach ($s in @($agentSvc, $updaterSvc) | Where-Object { $_.installed -and $_.state -ne 'Running' }) {
        [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Cloud Sync' -Title "$($s.name) is $($s.state)" -Detail 'The Cloud Sync agent on this server will not process provisioning requests.'))
    }
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-AzureADConnect-ProvisioningAgent/Admin'; Level = 1, 2, 3; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 200 -ErrorAction Stop)
        $local.events = @($ev | Select-Object -First 25 | ForEach-Object { [pscustomobject]@{ timeUtc = ConvertTo-Ad360Utc $_.TimeCreated; id = $_.Id; level = $_.LevelDisplayName; message = ($_.Message -split "`r?`n")[0] } })
        $local.eventSummary = @($ev | Group-Object Id | Sort-Object Count -Descending | ForEach-Object {
            $last = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            [pscustomobject]@{ id = [int]$_.Name; count = $_.Count; level = $last.LevelDisplayName; lastUtc = ConvertTo-Ad360Utc $last.TimeCreated; message = ($last.Message -split "`r?`n")[0] }
        })
        $errs24 = @($ev | Where-Object { $_.Level -le 2 -and $_.TimeCreated -gt (Get-Date).AddDays(-1) })
        $errs7 = @($ev | Where-Object { $_.Level -le 2 })
        if ($errs24.Count) {
            [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Cloud Sync' -Title "$($errs24.Count) agent error event(s) in the last 24 hours" -Detail "Latest: event $($errs24[0].Id), $(($errs24[0].Message -split "`r?`n")[0])"))
        } elseif ($errs7.Count) {
            $ids = ($errs7 | Group-Object Id | ForEach-Object { $_.Name }) -join ', '
            [void]$findings.Add((New-Ad360Finding -Severity info -Area 'Cloud Sync' -Title "$($errs7.Count) agent error event(s) in the last 7 days, none in the last 24 hours" -Detail "Event IDs: $ids. 12009 and 12033 mean the agent's gMSA was denied registry access; repair the agent if they come back."))
        }
    } catch { }

    # Tail the newest trace log (last 2 MB) for access-denied lines
    try {
        $trace = Get-ChildItem 'C:\ProgramData\Microsoft\Azure AD Connect Provisioning Agent\Trace' -Filter *.log -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($trace) {
            $fs = [IO.File]::Open($trace.FullName, 'Open', 'Read', 'ReadWrite')
            try {
                $len = [Math]::Min(2MB, $fs.Length); [void]$fs.Seek(-$len, 'End')
                $buf = New-Object byte[] $len; [void]$fs.Read($buf, 0, $len)
                $text = [Text.Encoding]::UTF8.GetString($buf)
            } finally { $fs.Close() }
            $local.traceFile = $trace.Name
            $local.traceDeniedCount = ([regex]::Matches($text, 'access (to the path .{0,200}? )?is denied', 'IgnoreCase')).Count
        }
    } catch { }

    foreach ($ep in @('login.microsoftonline.com', "$tenant.registration.msappproxy.net", "$tenant.syncfabric.bootstrap.his.msappproxy.net", 'graph.microsoft.com')) {
        $local.endpoints += [pscustomobject]@{ host = $ep; port = 443; reachable = (Test-Ad360Port -HostName $ep -Port 443 -TimeoutMs 3000) }
    }
    foreach ($e in $local.endpoints | Where-Object { -not $_.reachable }) {
        [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Cloud Sync' -Title "Agent endpoint unreachable: $($e.host):443" -Detail 'The agent needs outbound 443 to this host.'))
    }
}

# ---------- Cloud side (Graph) ----------
$cloud = [pscustomobject]@{ mode = $cfg.cloudSync.graphMode; connected = $false; account = $null; error = $null; organization = $null; jobs = @(); agents = @(); provisioningFailures = @(); provisioningError = $null }

# Start-Ad360.ps1 hands this runspace a short-lived token from its own Graph sign-in ($Ad360GraphToken);
# run standalone, the collector uses the Graph PowerShell session instead.
$token = Get-Variable -Name Ad360GraphToken -ValueOnly -ErrorAction SilentlyContinue
function Invoke-G([string]$Uri) {
    if ($token) { Invoke-RestMethod -Method GET -Uri $Uri -Headers @{ Authorization = "Bearer $token" } -ErrorAction Stop }
    else { Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject -ErrorAction Stop }
}

if ($cfg.cloudSync.graphMode -ne 'none') {
    try {
        if ($token) {
            $cloud.connected = $true
            $cloud.account = Get-Variable -Name Ad360GraphAccount -ValueOnly -ErrorAction SilentlyContinue
        } else {
            Import-Module Microsoft.Graph.Authentication -Verbose:$false -ErrorAction Stop
            if ($cfg.cloudSync.graphMode -eq 'certificate' -and -not (Get-MgContext)) {
                Connect-MgGraph -TenantId $tenant -ClientId $cfg.cloudSync.clientId -CertificateThumbprint $cfg.cloudSync.certificateThumbprint -NoWelcome -ErrorAction Stop
            }
            $ctx = Get-MgContext
            if (-not $ctx) { throw 'Not signed in to Microsoft Graph. Start ad360 with -SignIn, or set graphMode to certificate in config.json.' }
            $cloud.connected = $true
            $cloud.account = if ($ctx.Account) { $ctx.Account } else { "app $($ctx.ClientId)" }
        }

        try {
            $org = (Invoke-G 'https://graph.microsoft.com/v1.0/organization?$select=displayName,onPremisesSyncEnabled,onPremisesLastSyncDateTime,onPremisesLastPasswordSyncDateTime').value | Select-Object -First 1
            $cloud.organization = [pscustomobject]@{ name = $org.displayName; syncEnabled = $org.onPremisesSyncEnabled; lastSyncUtc = $org.onPremisesLastSyncDateTime; lastPasswordSyncUtc = $org.onPremisesLastPasswordSyncDateTime }
        } catch { }

        $sps = @((Invoke-G "https://graph.microsoft.com/beta/servicePrincipals?`$filter=applicationTemplateId eq '1a4721b3-e57f-4451-ae87-ef078703ec94'&`$select=id,displayName,appId").value)
        foreach ($sp in $sps) {
            $jobs = @((Invoke-G "https://graph.microsoft.com/beta/servicePrincipals/$($sp.id)/synchronization/jobs").value)
            foreach ($j in $jobs) {
                $st = $j.status
                $containers = @(); $groups = @(); $scopeNote = $null
                if ($j.templateId -eq 'AD2AADProvisioning') {
                    try {
                        $schema = Invoke-G "https://graph.microsoft.com/beta/servicePrincipals/$($sp.id)/synchronization/jobs/$($j.id)/schema"
                        foreach ($rule in $schema.synchronizationRules) {
                            if ($rule.containerFilter -and $rule.containerFilter.includedContainers) { $containers += @($rule.containerFilter.includedContainers) }
                            if ($rule.groupFilter -and $rule.groupFilter.includedGroups) { $groups += @($rule.groupFilter.includedGroups) }
                        }
                        $containers = @($containers | Sort-Object -Unique); $groups = @($groups | Sort-Object -Unique)
                        if (-not $containers.Count -and -not $groups.Count) { $scopeNote = 'All users and groups in the domain' }
                    } catch { $scopeNote = "Schema not readable: $($_.Exception.Message)" }
                }
                $q = $st.quarantine
                $counts = @($st.synchronizedEntryCountByType | ForEach-Object { [pscustomobject]@{ type = $_.key; count = $_.value } })
                $job = [pscustomobject]@{
                    servicePrincipal = $sp.displayName; jobId = $j.id; template = $j.templateId
                    status = $st.code
                    lastExecution = if ($st.lastExecution) { [pscustomobject]@{ state = $st.lastExecution.state; beganUtc = $st.lastExecution.timeBegan; endedUtc = $st.lastExecution.timeEnded; error = $st.lastExecution.error } } else { $null }
                    lastSuccessUtc = $st.lastSuccessfulExecution.timeEnded
                    lastSuccessWithExportsUtc = $st.lastSuccessfulExecutionWithExports.timeEnded
                    steadyStateLastUtc = $st.steadyStateLastAchievedTime
                    successiveFailures = $st.countSuccessiveCompleteFailures
                    escrowsPruned = $st.escrowsPruned
                    quarantine = if ($q) { [pscustomobject]@{ reason = $q.reason; since = $q.currentBegan; nextAttempt = $q.nextAttempt; seriesCount = $q.seriesCount; error = $q.error } } else { $null }
                    entryCounts = $counts
                    schedule = if ($j.schedule) { [pscustomobject]@{ state = $j.schedule.state; interval = $j.schedule.interval } } else { $null }
                    troubleshootingUrl = $st.troubleshootingUrl
                    scopeContainers = $containers; scopeGroups = $groups; scopeNote = $scopeNote
                }
                $cloud.jobs += $job

                $label = "$($sp.displayName) ($($j.templateId))"
                if ($st.code -eq 'Quarantine' -or $q) {
                    $why = if ($q.error.message) { $q.error.message } else { $q.reason }
                    [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Cloud Sync' -Title "Job in quarantine: $label" -Detail "Since $($q.currentBegan). $why"))
                } elseif ($st.code -eq 'Paused' -or ($j.schedule -and $j.schedule.state -eq 'Disabled')) {
                    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Cloud Sync' -Title "Job is paused: $label" -Detail 'Nothing provisions until it is started again in the portal.'))
                }
                if ($st.lastExecution.error -and $st.lastExecution.error.message) {
                    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Cloud Sync' -Title "Last run of $label reported an error" -Detail "$($st.lastExecution.error.code): $($st.lastExecution.error.message)"))
                }
                if ($st.countSuccessiveCompleteFailures -gt 0) {
                    [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Cloud Sync' -Title "$($st.countSuccessiveCompleteFailures) consecutive failed runs: $label" -Detail 'Check the provisioning logs in the Entra admin center.'))
                }
            }
        }
        if (-not $sps.Count) {
            [void]$findings.Add((New-Ad360Finding -Severity info -Area 'Cloud Sync' -Title 'No Cloud Sync configuration found in the tenant' -Detail 'No service principal from the AD-to-Entra provisioning template exists.'))
        }

        # Optional extras; ignore if the signed-in account lacks the permission.
        try {
            $groupsResp = Invoke-G 'https://graph.microsoft.com/beta/onPremisesPublishingProfiles/provisioning/agentGroups?$expand=agents'
            foreach ($g in $groupsResp.value) { foreach ($a in $g.agents) { $cloud.agents += [pscustomobject]@{ group = $g.displayName; machine = $a.machineName; ip = $a.externalIp; status = $a.status } } }
        } catch { }
        try {
            $since = (Get-Date).ToUniversalTime().AddHours(-24).ToString('yyyy-MM-ddTHH:mm:ssZ')
            $pl = Invoke-G "https://graph.microsoft.com/beta/auditLogs/provisioning?`$filter=activityDateTime ge $since and provisioningStatusInfo/status eq 'failure'&`$top=25"
            $cloud.provisioningFailures = @($pl.value | ForEach-Object { [pscustomobject]@{ timeUtc = $_.activityDateTime; action = $_.provisioningAction; source = $_.sourceIdentity.displayName; target = $_.targetIdentity.displayName; error = $_.provisioningStatusInfo.errorInformation.reason } })
            if ($cloud.provisioningFailures.Count) {
                [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Cloud Sync' -Title "$($cloud.provisioningFailures.Count) provisioning failure(s) in the last 24 hours" -Detail "Latest: $($cloud.provisioningFailures[0].source), $($cloud.provisioningFailures[0].error)"))
            }
        } catch { $cloud.provisioningError = $_.Exception.Message }
    } catch {
        $cloud.error = $_.Exception.Message
        [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Cloud Sync' -Title 'Cloud-side status unavailable' -Detail $cloud.error))
    }
}

if ($local.traceDeniedCount -gt 0) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Cloud Sync' -Title "$($local.traceDeniedCount) access-denied line(s) in the latest agent trace" -Detail "From the last 2 MB of $($local.traceFile). The agent's gMSA is missing a right it expects; a repair with the agent wizard recreates the permissions."))
}

$result = [pscustomobject]@{
    collectedAt = ConvertTo-Ad360Utc (Get-Date)
    durationMs = [int]((Get-Date) - $started).TotalMilliseconds
    server = $env:COMPUTERNAME
    tenantId = $tenant
    local = $local
    cloud = $cloud
    findings = @($findings)
}
Write-Ad360Data -Name 'cloud-sync' -Object $result
$result
