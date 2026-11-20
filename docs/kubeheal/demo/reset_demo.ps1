<#
.SYNOPSIS
  Removes the scratch objects of scripted KubeHeal demo runs. Dry run by default.

.DESCRIPTION
  Runs only against the k3d-kubeheal context. Without -Apply it prints the plan (one PLAN: line per
  action) and runs no command that changes anything. With -Apply it prints the plan and then executes it.

  Scratch (demo) objects are defined exactly as:
    - Deployments, Services, PVCs, HPAs, NetworkPolicies and VolumeSnapshots in dev, prod and staging
      that carry the label kubeheal.io/scripted (any value) OR whose name starts with f3-,
      f5-scripted-, f7-scripted- or f10-scripted-;
    - run-owned Redis keys of those scratch workloads: kubeheal:baseline:<ns>:<name>,
      kubeheal:rollback:<ns>:<name>, kubeheal:security:score:<ns>:<name>.

  Snapshot freezes: this script NEVER deletes a kubeheal:snapfreeze key. If any freeze key is held in dev,
  prod or staging, the plan prints BLOCKED lines, a dry run says -Apply would stop, and -Apply changes
  nothing and exits with code 3. Release each freeze on its incident page in the dashboard (it writes the
  ledger entry first), then run the script again.

  Never touched (printed as SKIP (safety record) when found): anything named victim-app, the PVC
  victim-data and every VolumeSnapshot whose source PVC is victim-data, baselines of victim-app,
  vetoes, Fusion incident contexts, incident locks, circuit breaker keys, ledger data, secrets.
  Pending approvals and the escalation stream are only reported. Port-forwards and the cluster lock
  file are not touched. If the global mode is not test, the plan includes switching it to test.

.PARAMETER Context
  Must be exactly k3d-kubeheal. Anything else is refused with exit code 2 before any external command.

.PARAMETER Apply
  Execute the plan. Without it nothing is changed.

.PARAMETER DashboardUrl
  Base URL of the dashboard port-forward, used only to report pending approvals (default http://localhost:8500).
#>
param(
    [string]$Context = 'k3d-kubeheal',
    [switch]$Apply,
    [string]$DashboardUrl = 'http://localhost:8500'
)

if ($Context -cne 'k3d-kubeheal') {
    Write-Output 'REFUSING: this script only runs against k3d-kubeheal'
    exit 2
}

$ErrorActionPreference = 'Continue'
$KubeContext = 'k3d-kubeheal'
$Namespaces = @('dev', 'prod', 'staging')
$ScratchNameRegex = '^(f3-|f5-scripted-|f7-scripted-|f10-scripted-)'
$ProtectedNameRegex = '^victim-(app|data)'
$ScratchLabel = 'kubeheal.io/scripted'
$ProtectedSourcePvc = 'victim-data'

# Delete order: dependents first, PVCs last. Resource is the kubectl type, Noun is the plan wording.
$Kinds = @(
    @{ Resource = 'horizontalpodautoscalers'; Delete = 'hpa';             Noun = 'HPA' },
    @{ Resource = 'networkpolicies';          Delete = 'networkpolicy';   Noun = 'NetworkPolicy' },
    @{ Resource = 'deployments';              Delete = 'deployment';      Noun = 'Deployment' },
    @{ Resource = 'services';                 Delete = 'service';         Noun = 'Service' },
    @{ Resource = 'volumesnapshots.snapshot.storage.k8s.io'; Delete = 'volumesnapshots.snapshot.storage.k8s.io'; Noun = 'VolumeSnapshot' },
    @{ Resource = 'persistentvolumeclaims';   Delete = 'pvc';             Noun = 'PVC' }
)
# snapfreeze keys are deliberately NOT in this list: this script never deletes a snapfreeze key. A held
# freeze must be released through the dashboard release path (ledger entry first); see the freeze guard below.
$RedisPrefixes = @('kubeheal:baseline', 'kubeheal:rollback', 'kubeheal:security:score')
$RedisProtectedPatterns = @('kubeheal:baseline-veto:*', 'kubeheal:fusion:incident:*', 'kubeheal:incident-lock:*', 'kubeheal:cbw:*')

function Invoke-Kube {
    # Every kubectl call passes --context k3d-kubeheal. Never throws.
    param([string[]]$KubeArgs)
    try {
        $raw = & kubectl --context $KubeContext @KubeArgs 2>&1
        $code = $LASTEXITCODE
        $text = (($raw | ForEach-Object { "$_" }) -join "`n").Trim()
        return [pscustomobject]@{ Code = $code; Text = $text }
    }
    catch {
        return [pscustomobject]@{ Code = 127; Text = $_.Exception.Message }
    }
}

function Invoke-Redis {
    param([string[]]$RedisArgs)
    Invoke-Kube -KubeArgs (@('-n', 'kubeheal', 'exec', 'redis-0', '--', 'redis-cli', '--no-auth-warning') + $RedisArgs)
}

function ConvertFrom-JsonSafe {
    param([string]$Text)
    if (-not $Text) { return $null }
    try { return ($Text | ConvertFrom-Json) } catch { return $null }
}

function Test-Protected { param([string]$Name) return ($Name -cmatch $ProtectedNameRegex) }

function Test-ScratchName { param([string]$Name) return ($Name -cmatch $ScratchNameRegex) }

function Get-Labels {
    param($Item)
    $h = @{}
    if ($Item.metadata.labels) { foreach ($p in $Item.metadata.labels.PSObject.Properties) { $h[$p.Name] = [string]$p.Value } }
    return $h
}

function Get-RedisKeys {
    param([string]$Pattern)
    $r = Invoke-Redis @('--scan', '--pattern', $Pattern)
    if ($r.Code -ne 0 -or -not $r.Text) { return @() }
    return @($r.Text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -like 'kubeheal:*' })
}

$Plan = New-Object System.Collections.Generic.List[object]
$ScratchWorkloads = New-Object System.Collections.Generic.HashSet[string]
$Notes = New-Object System.Collections.Generic.List[string]

Write-Host ('reset_demo, context {0}, mode {1}' -f $KubeContext, $(if ($Apply) { 'APPLY' } else { 'DRY RUN (nothing is changed)' }))

# Global mode
$r = Invoke-Kube @('-n', 'kubeheal', 'get', 'configmap', 'kubeheal-mode', '-o', 'jsonpath={.data.mode}')
$mode = if ($r.Code -eq 0) { $r.Text } else { '' }
if ($mode -ne 'test') {
    $Plan.Add([pscustomobject]@{ Type = 'mode'; Text = ("PLAN: set kubeheal-mode to test (currently '{0}')" -f $(if ($mode) { $mode } else { 'unreadable' })) })
}

# Kubernetes objects
foreach ($k in $Kinds) {
    foreach ($ns in $Namespaces) {
        $r = Invoke-Kube @('get', $k.Resource, '-n', $ns, '-o', 'json')
        $j = ConvertFrom-JsonSafe $r.Text
        if ($r.Code -ne 0 -or $null -eq $j) {
            $Notes.Add(("REPORT: could not list {0} in {1}: {2}" -f $k.Noun, $ns, ($r.Text -replace '\s+', ' ')))
            continue
        }
        foreach ($item in @($j.items)) {
            $name = [string]$item.metadata.name
            $labels = Get-Labels $item
            $isSnapshot = ($k.Noun -eq 'VolumeSnapshot')
            $source = ''
            if ($isSnapshot) {
                $source = [string]$item.spec.source.persistentVolumeClaimName
                if (-not $source -and $labels.ContainsKey('kubeheal/source-pvc')) { $source = $labels['kubeheal/source-pvc'] }
            }
            $protected = (Test-Protected $name) -or ($isSnapshot -and ($source -ceq $ProtectedSourcePvc -or (Test-Protected $source)))
            $scratch = $labels.ContainsKey($ScratchLabel) -or (Test-ScratchName $name)
            if ($protected) {
                Write-Host ('SKIP (safety record): {0} {1}/{2}{3}' -f $k.Noun, $ns, $name, $(if ($source) { " (source PVC $source)" } else { '' }))
                continue
            }
            if (-not $scratch) {
                if ($isSnapshot -and $source -and (Test-ScratchName $source)) {
                    $Notes.Add(("REPORT: VolumeSnapshot {0}/{1} has scratch source PVC {2} but no scratch label or name; not touched" -f $ns, $name, $source))
                }
                continue
            }
            [void]$ScratchWorkloads.Add($name)
            $Plan.Add([pscustomobject]@{ Type = 'kube'; Namespace = $ns; Resource = $k.Delete; Noun = $k.Noun; Name = $name
                    Text = ('PLAN: delete {0} {1}/{2}' -f $k.Noun, $ns, $name) })
        }
    }
}

# Run-owned Redis keys of scratch workloads
foreach ($ns in $Namespaces) {
    foreach ($prefix in $RedisPrefixes) {
        $full = "${prefix}:${ns}:"
        foreach ($key in (Get-RedisKeys "${full}*")) {
            if (-not $key.StartsWith($full)) { continue }
            $segments = @($key.Substring($full.Length).Split(':'))
            if (@($segments | Where-Object { Test-Protected $_ }).Count -gt 0) {
                Write-Host ('SKIP (safety record): redis key {0}' -f $key)
                continue
            }
            $match = @($segments | Where-Object { (Test-ScratchName $_) -or $ScratchWorkloads.Contains($_) }).Count -gt 0
            if ($match) { $Plan.Add([pscustomobject]@{ Type = 'redis'; Key = $key; Text = ('PLAN: delete redis key {0}' -f $key) }) }
        }
    }
}

# Freeze guard: any held snapshot freeze blocks the whole reset. The script never deletes a snapfreeze key.
$HeldFreezes = New-Object System.Collections.Generic.List[string]
foreach ($ns in $Namespaces) {
    foreach ($key in (Get-RedisKeys "kubeheal:snapfreeze:${ns}:*")) {
        if (-not $key.StartsWith("kubeheal:snapfreeze:${ns}:")) { continue }
        $v = Invoke-Redis @('GET', $key)
        $holder = if ($v.Code -eq 0 -and $v.Text) { $v.Text } else { 'unknown' }
        $HeldFreezes.Add(("{0} (held by incident {1})" -f $key, $holder))
    }
}

# Safety records that are never touched
foreach ($pattern in $RedisProtectedPatterns) {
    $n = @(Get-RedisKeys $pattern).Count
    if ($n -gt 0) { Write-Host ('SKIP (safety record): {0} redis key(s) match {1}' -f $n, $pattern) }
}

# Report only
$token = ''
$r = Invoke-Kube @('-n', 'kubeheal', 'get', 'secret', 'kubeheal-dashboard-admin', '-o', 'jsonpath={.data.token}')
if ($r.Code -eq 0 -and $r.Text) {
    try { $token = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($r.Text.Trim())) } catch { $token = '' }
}
if ($token) {
    try {
        $resp = Invoke-RestMethod -Uri ($DashboardUrl.TrimEnd('/') + '/api/approvals') -Headers @{ Authorization = "Bearer $token" } -TimeoutSec 10
        $ids = @(@($resp.pending) | ForEach-Object { $_.incident_id })
        $count = if ($null -ne $resp.count) { [int]$resp.count } else { $ids.Count }
        $Notes.Add(("REPORT: pending approvals {0}{1} (not changed)" -f $count, $(if ($ids.Count -gt 0) { ': ' + ($ids -join ', ') } else { '' })))
    }
    catch { $Notes.Add(("REPORT: pending approvals unknown, GET /api/approvals failed: {0}" -f ($_.Exception.Message -replace '\s+', ' '))) }
    $token = ''
}
else { $Notes.Add('REPORT: pending approvals unknown, dashboard admin token not readable (not changed)') }
$r = Invoke-Redis @('XLEN', 'kubeheal.escalations')
if ($r.Code -eq 0 -and $r.Text -match '^\d+$') { $Notes.Add(("REPORT: escalation stream kubeheal.escalations holds {0} entries (history, not changed)" -f $r.Text)) }
else { $Notes.Add('REPORT: escalation stream length unknown (not changed)') }

# Plan output
Write-Host ''
if ($Plan.Count -eq 0) { Write-Host 'PLAN: nothing to do (no scratch objects, no scratch keys, mode is test)' }
foreach ($p in $Plan) { Write-Host $p.Text }
foreach ($n in $Notes) { Write-Host $n }
foreach ($f in $HeldFreezes) { Write-Host ('BLOCKED: snapshot freeze held: {0}' -f $f) }
if ($HeldFreezes.Count -gt 0) {
    Write-Host 'BLOCKED: release each held freeze on its incident page in the dashboard (Release snapshot freeze, reason of at least 10 characters, needs an enforce window and a ledger entry), then run this script again. It never deletes a snapfreeze key itself.'
}
Write-Host ''

if (-not $Apply) {
    if ($HeldFreezes.Count -gt 0) { Write-Host ('DRY RUN: {0} planned action(s), nothing was changed. -Apply would STOP because {1} snapshot freeze(s) are held.' -f $Plan.Count, $HeldFreezes.Count); exit 0 }
    Write-Host ('DRY RUN: {0} planned action(s), nothing was changed. Re-run with -Apply to execute them.' -f $Plan.Count)
    exit 0
}

if ($HeldFreezes.Count -gt 0) {
    Write-Host ('APPLY REFUSED: {0} snapshot freeze(s) are held; nothing was changed.' -f $HeldFreezes.Count)
    exit 3
}

# Apply
Write-Host ('APPLY: executing {0} action(s) from the plan above' -f $Plan.Count)
$failures = 0
foreach ($p in $Plan) {
    $ok = $false
    $detail = ''
    switch ($p.Type) {
        'mode' {
            $tmp = [System.IO.Path]::GetTempFileName()
            try {
                [System.IO.File]::WriteAllText($tmp, '{"data":{"mode":"test"}}')
                $e = Invoke-Kube @('-n', 'kubeheal', 'patch', 'configmap', 'kubeheal-mode', '--type', 'merge', '--patch-file', $tmp)
                $ok = ($e.Code -eq 0); $detail = $e.Text
            }
            finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        }
        'kube' {
            if ($Namespaces -notcontains $p.Namespace -or (Test-Protected $p.Name)) { $detail = 'refused by safety guard'; break }
            $e = Invoke-Kube @('delete', $p.Resource, $p.Name, '-n', $p.Namespace, '--ignore-not-found=true', '--timeout=120s')
            $ok = ($e.Code -eq 0); $detail = $e.Text
        }
        'redis' {
            $segs = @($p.Key.Split(':'))
            if ($p.Key -cnotmatch '^kubeheal:(baseline|rollback|security:score):(dev|prod|staging):[^*?\[\]\s]+$' -or @($segs | Where-Object { Test-Protected $_ }).Count -gt 0) { $detail = 'refused by safety guard'; break }
            $e = Invoke-Redis @('DEL', $p.Key)
            $ok = ($e.Code -eq 0); $detail = $e.Text
        }
    }
    if ($ok) { Write-Host ('DONE: {0}' -f ($p.Text -replace '^PLAN: ', '')) }
    else { $failures++; Write-Host ('FAILED: {0}: {1}' -f ($p.Text -replace '^PLAN: ', ''), ($detail -replace '\s+', ' ')) }
}
Write-Host ''
if ($failures -gt 0) { Write-Host ('APPLY finished with {0} failure(s)' -f $failures); exit 1 }
Write-Host 'APPLY finished, all actions succeeded'
exit 0
