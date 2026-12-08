# Entra Connect Sync: service, staging, scheduler, last run per connector, run errors, export counts, scope. Read-only.
# Uses only Get-* cmdlets from the ADSync module. Must run on the Connect server as a member of ADSyncAdmins/ADSyncOperators.

. "$PSScriptRoot\Common.ps1"
$ErrorActionPreference = 'Stop'
$cfg = Get-Ad360Config
$findings = New-Object System.Collections.ArrayList
$started = Get-Date
$nowUtc = (Get-Date).ToUniversalTime()

$svc = Get-Ad360ServiceInfo -Name 'ADSync'
$health = @(Get-Service -Name 'AzureADConnectHealth*' -ErrorAction SilentlyContinue | ForEach-Object { Get-Ad360ServiceInfo -Name $_.Name })

if (-not $svc.installed) {
    $r = [pscustomobject]@{ collectedAt = ConvertTo-Ad360Utc (Get-Date); installed = $false; server = $env:COMPUTERNAME; health = $health; findings = @() }
    Write-Ad360Data -Name 'connect-sync' -Object $r; return $r
}
if ($svc.state -ne 'Running') {
    [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Connect Sync' -Title 'ADSync service is not running' -Detail "State: $($svc.state)"))
}

Import-Module ADSync -Verbose:$false

# Global settings -> dictionary
$gs = @{}
(Get-ADSyncGlobalSettings).Parameters | ForEach-Object { $gs[$_.Name] = $_.Value }
$sched = Get-ADSyncScheduler

$staging = [bool]$sched.StagingModeEnabled
$settings = [pscustomobject]@{
    version              = $gs['Microsoft.Synchronize.ServerConfigurationVersion']
    stagingMode          = $staging
    signOnMethod         = $gs['Microsoft.UserSignIn.SignOnMethod']
    seamlessSso          = $gs['Microsoft.UserSignIn.DesktopSsoEnabled'] -eq 'True'
    sourceAnchor         = $gs['Microsoft.SynchronizationOption.AnchorAttribute']
    deleteThresholdOn    = $gs['Microsoft.OptionalFeature.ExportDeletionThreshold'] -eq 'True'
    deleteThreshold      = $gs['Microsoft.OptionalFeature.ExportDeletionThresholdValue']
    autoUpgrade          = $gs['Microsoft.OptionalFeature.AutoUpgradeState']
    groupFiltering       = $gs['Microsoft.OptionalFeature.GroupFiltering'] -eq 'True'
    hybridExchange       = $gs['Microsoft.OptionalFeature.HybridExchange'] -eq 'True'
    passwordWriteback    = $gs['Microsoft.OptionalFeature.PasswordWriteBack'] -eq 'True'
    groupWriteback       = $gs['Microsoft.OptionalFeature.GroupWriteBack'] -eq 'True'
    deviceWriteback      = $gs['Microsoft.OptionalFeature.DeviceWriteBack'] -eq 'True'
    tenantIdentityType   = $gs['Microsoft.AADConnector.IdentityType']
}
$scheduler = [pscustomobject]@{
    syncCycleEnabled   = [bool]$sched.SyncCycleEnabled
    suspended          = [bool]$sched.SchedulerSuspended
    inProgress         = [bool]$sched.SyncCycleInProgress
    maintenanceEnabled = [bool]$sched.MaintenanceEnabled
    interval           = "$($sched.CurrentlyEffectiveSyncCycleInterval)"
    nextPolicy         = "$($sched.NextSyncCyclePolicyType)"
    nextRunUtc         = ConvertTo-Ad360Utc $sched.NextSyncCycleStartTimeInUTC -AssumeUtc
    overdueMinutes     = 0
}

# Run history (ADSync dates are UTC)
$history = @(Get-ADSyncRunProfileResult -NumberRequested 300 | Sort-Object StartDate -Descending)
$lastCycleUtc = $null
if ($history.Count) { $lastCycleUtc = [datetime]::SpecifyKind([datetime]$history[0].StartDate, 'Utc') }

if ($sched.NextSyncCycleStartTimeInUTC -and $scheduler.syncCycleEnabled -and -not $scheduler.suspended -and -not $scheduler.inProgress) {
    $next = [datetime]::SpecifyKind([datetime]$sched.NextSyncCycleStartTimeInUTC, 'Utc')
    $late = ($nowUtc - $next).TotalMinutes
    if ($late -gt [double]$cfg.connectSync.overdueGraceMinutes) {
        $scheduler.overdueMinutes = [int]$late
        $lastTxt = if ($lastCycleUtc) { $lastCycleUtc.ToString('yyyy-MM-dd HH:mm') + ' UTC' } else { 'never' }
        [void]$findings.Add((New-Ad360Finding -Severity bad -Area 'Connect Sync' -Title "Sync scheduler is overdue by $([int]$late) minutes" -Detail "Next cycle was due at $($next.ToString('yyyy-MM-dd HH:mm')) UTC but has not started. Last run started $lastTxt. The scheduler reports enabled, not suspended and idle, so check the ADSync service and the Application event log."))
    }
}
if (-not $scheduler.syncCycleEnabled) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Connect Sync' -Title 'Sync scheduler is disabled' -Detail 'SyncCycleEnabled is False, so no automatic cycles run.'))
}
if ($scheduler.suspended) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Connect Sync' -Title 'Sync scheduler is suspended' -Detail 'Usually set during an upgrade or by an admin; cycles will not start until it is resumed.'))
}

function Get-StepDetail($runHistoryId) {
    $steps = @(Get-ADSyncRunStepResult -RunHistoryId $runHistoryId -ErrorAction SilentlyContinue)
    $errs = @()
    foreach ($s in $steps) {
        if ($s.SyncErrors -and $s.SyncErrors.SyncErrorsXml) {
            try {
                $x = [xml]$s.SyncErrors.SyncErrorsXml
                foreach ($e in $x.DocumentElement.ChildNodes) {
                    if ($e.NodeType -ne 'Element') { continue }
                    $errs += [pscustomobject]@{
                        kind = $e.LocalName; dn = $e.GetAttribute('dn')
                        type = ($e.SelectSingleNode('error-type')).InnerText
                        firstOccurred = ($e.SelectSingleNode('first-occurred')).InnerText
                        detail = (($e.SelectSingleNode('.//extra-error-details')) | ForEach-Object { $_.InnerText }) -join ' '
                    }
                }
            } catch { }
        }
    }
    [pscustomobject]@{
        exportAdd = ($steps | Measure-Object ExportAdd -Sum).Sum
        exportUpdate = ($steps | Measure-Object ExportUpdate -Sum).Sum
        exportRename = ($steps | Measure-Object ExportRename -Sum).Sum
        exportDelete = ($steps | Measure-Object ExportDelete -Sum).Sum
        exportFailure = ($steps | Measure-Object ExportFailure -Sum).Sum
        stageAdd = ($steps | Measure-Object StageAdd -Sum).Sum
        stageUpdate = ($steps | Measure-Object StageUpdate -Sum).Sum
        stageDelete = ($steps | Measure-Object StageDelete -Sum).Sum
        stageFailure = ($steps | Measure-Object StageFailure -Sum).Sum
        flowFailure = ($steps | Measure-Object FlowFailure -Sum).Sum
        errors = @($errs | Select-Object -First 25)
        errorCount = $errs.Count
    }
}

function Convert-Run($r, [switch]$WithSteps) {
    $o = [pscustomobject]@{
        connector = $r.ConnectorName; profile = $r.RunProfileName; result = $r.Result; runNumber = $r.RunNumber
        startUtc = ConvertTo-Ad360Utc $r.StartDate -AssumeUtc; endUtc = ConvertTo-Ad360Utc $r.EndDate -AssumeUtc
        detail = $null
    }
    if ($WithSteps) { $o.detail = Get-StepDetail $r.RunHistoryId }
    $o
}

# Connectors
$connectors = @()
foreach ($c in Get-ADSyncConnector) {
    $runs = @($history | Where-Object ConnectorName -eq $c.Name)
    $lastByProfile = @($runs | Group-Object RunProfileName | ForEach-Object { Convert-Run ($_.Group | Select-Object -First 1) -WithSteps })
    $lastExport = $runs | Where-Object { $_.RunProfileName -match 'Export' } | Select-Object -First 1
    $stats = $null
    try { $stats = Get-ADSyncConnectorStatistics -ConnectorName $c.Name } catch { }
    $scope = @()
    if ($c.Type -eq 'AD') {
        $scope = @($c.Partitions | Where-Object { $_.Selected -ne $false } | ForEach-Object {
            [pscustomobject]@{
                partition = $_.Name
                include = @($_.ConnectorPartitionScope.ContainerInclusionList)
                exclude = @($_.ConnectorPartitionScope.ContainerExclusionList)
            }
        })
    }
    $pending = if ($stats) { [pscustomobject]@{ adds = $stats.ExportAdds; updates = $stats.ExportUpdates; deletes = $stats.ExportDeletes } } else { $null }
    $connectors += [pscustomobject]@{
        name = $c.Name; type = "$($c.Type)"; id = "$($c.Identifier)"
        lastRuns = $lastByProfile
        lastExport = if ($lastExport) { Convert-Run $lastExport -WithSteps } else { $null }
        pendingExports = $pending
        connectorSpaceObjects = if ($stats) { $stats.TotalConnectors } else { $null }
        scope = $scope
    }
    if ($pending -and ($pending.adds + $pending.updates + $pending.deletes) -gt 0) {
        $total = $pending.adds + $pending.updates + $pending.deletes
        if ($staging) {
            [void]$findings.Add((New-Ad360Finding -Severity info -Area 'Connect Sync' -Title "$total exports are queued for '$($c.Name)'" -Detail "Adds $($pending.adds), updates $($pending.updates), deletes $($pending.deletes). They go out the moment staging mode is turned off, so review them with csexport first."))
        } elseif ($pending.deletes -gt 0) {
            [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Connect Sync' -Title "$($pending.deletes) deletes pending for '$($c.Name)'" -Detail 'Confirm these are expected before the next export run.'))
        }
    }
}

# Failed runs and errors
$cut24 = $nowUtc.AddHours(-24)
$failed = @($history | Where-Object { $_.Result -ne 'success' } | Select-Object -First 15 | ForEach-Object { Convert-Run $_ -WithSteps })
$failed24 = @($failed | Where-Object { [datetime]$_.startUtc -gt $cut24 })
if ($failed24.Count) {
    $sev = if (@($failed24 | Where-Object { $_.result -notmatch 'completed-.*warnings|completed-no-objects' }).Count) { 'bad' } else { 'warn' }
    [void]$findings.Add((New-Ad360Finding -Severity $sev -Area 'Connect Sync' -Title "$($failed24.Count) run(s) did not succeed in the last 24 hours" -Detail (($failed24 | Select-Object -First 3 | ForEach-Object { "$($_.connector) / $($_.profile): $($_.result)" }) -join '; ')))
}

$events = @()
try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Directory Synchronization', 'ADSync'; Level = 1, 2, 3; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 50 -ErrorAction Stop |
        ForEach-Object { [pscustomobject]@{ timeUtc = ConvertTo-Ad360Utc $_.TimeCreated; id = $_.Id; level = $_.LevelDisplayName; provider = $_.ProviderName; message = ($_.Message -split "`r?`n")[0] } })
} catch { }
$errEvents = @($events | Where-Object { $_.level -in 'Error', 'Critical' })
if ($errEvents.Count) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Connect Sync' -Title "$($errEvents.Count) sync error event(s) in the last 24 hours" -Detail "Latest: event $($errEvents[0].id), $($errEvents[0].message)"))
}

# Rules
$rules = @(Get-ADSyncRule)
$custom = @($rules | Where-Object { -not $_.IsStandardRule })
$noFlow = @($rules | Where-Object { "$($_.LinkType)" -eq 'JoinNoFlow' -or ($_.AttributeFlowMappings | Where-Object { $_.Destination -eq 'cloudNoFlow' }) })
$connNames = @{}; Get-ADSyncConnector | ForEach-Object { $connNames["$($_.Identifier)"] = $_.Name }
function Format-Conditions($groups, [string]$listProp) {
    # Groups are OR'ed; conditions inside a group are AND'ed.
    @($groups | ForEach-Object {
        $conds = @($_.$listProp)
        if ($listProp -eq 'ScopeConditionList') { ($conds | ForEach-Object { "$($_.Attribute) $($_.ComparisonOperator) '$($_.ComparisonValue)'" }) -join ' AND ' }
        else { ($conds | ForEach-Object { "CS.$($_.CSAttribute) = MV.$($_.MVAttribute)" }) -join ' AND ' }
    } | Where-Object { $_ })
}
$allRules = @($rules | Sort-Object Direction, Precedence | ForEach-Object {
    [pscustomobject]@{
        name = $_.Name; direction = "$($_.Direction)"; precedence = $_.Precedence; connector = $connNames["$($_.Connector)"]
        source = $_.SourceObjectType; target = $_.TargetObjectType; linkType = "$($_.LinkType)"
        disabled = [bool]$_.Disabled; standard = [bool]$_.IsStandardRule; passwordSync = [bool]$_.EnablePasswordSync
        description = $_.Description
        scope = Format-Conditions $_.ScopeFilter 'ScopeConditionList'
        join = Format-Conditions $_.JoinFilter 'JoinConditionList'
        flows = @($_.AttributeFlowMappings | ForEach-Object {
            [pscustomobject]@{ target = $_.Destination; type = "$($_.FlowType)"; source = if ("$($_.FlowType)" -eq 'Expression') { $_.Expression } else { @($_.Source) -join ', ' }; once = [bool]$_.ExecuteOnce; merge = "$($_.ValueMergeType)" }
        })
    }
})
$rulesInfo = [pscustomobject]@{
    all = $allRules
    total = $rules.Count; custom = $custom.Count; disabled = @($rules | Where-Object Disabled).Count
    customRules = @($custom | ForEach-Object { [pscustomobject]@{ name = $_.Name; direction = "$($_.Direction)"; precedence = $_.Precedence; disabled = $_.Disabled; linkType = "$($_.LinkType)" } })
    noFlowRules = @($noFlow | ForEach-Object { $_.Name })
}

$phs = $null
try {
    $adConn = $cfg.connectSync.adConnectorName
    $p = Get-ADSyncAADPasswordSyncConfiguration -SourceConnector $adConn -ErrorAction Stop
    $phs = [pscustomobject]@{ enabled = [bool]$p.Enabled; sourceConnector = $adConn }
} catch { }

if ($settings.deleteThresholdOn -ne $true) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Connect Sync' -Title 'Accidental-delete threshold is off' -Detail 'Turn it back on so a mass delete in AD cannot flow to Entra unchecked.'))
}
if ($staging) {
    [void]$findings.Add((New-Ad360Finding -Severity info -Area 'Connect Sync' -Title 'Connect Sync is in staging mode' -Detail 'It imports and synchronizes but exports nothing to AD or Entra, and does not sync password hashes.'))
}
foreach ($h in $health | Where-Object { $_.state -ne 'Running' }) {
    [void]$findings.Add((New-Ad360Finding -Severity warn -Area 'Connect Health' -Title "$($h.name) is $($h.state)" -Detail 'The Connect Health agent is installed but not running.'))
}

$result = [pscustomobject]@{
    collectedAt = ConvertTo-Ad360Utc (Get-Date)
    durationMs = [int]((Get-Date) - $started).TotalMilliseconds
    installed = $true
    server = $env:COMPUTERNAME
    service = $svc
    health = $health
    settings = $settings
    scheduler = $scheduler
    lastCycleUtc = if ($lastCycleUtc) { ConvertTo-Ad360Utc $lastCycleUtc -AssumeUtc } else { $null }
    connectors = $connectors
    recentRuns = @($history | Select-Object -First 16 | ForEach-Object { Convert-Run $_ })
    failedRuns = $failed
    historyRuns = $history.Count
    historySuccessRate = if ($history.Count) { [math]::Round(100 * @($history | Where-Object Result -eq 'success').Count / $history.Count, 1) } else { $null }
    events = $events
    rules = $rulesInfo
    passwordHashSync = $phs
    findings = @($findings)
}
Write-Ad360Data -Name 'connect-sync' -Object $result
$result
