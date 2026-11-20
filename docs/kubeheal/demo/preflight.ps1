<#
.SYNOPSIS
  Read-only preflight for the KubeHeal k3d demo. Prints a table of checks, then READY or NOT READY.

.DESCRIPTION
  Runs only against the k3d-kubeheal context. It reads state and never changes anything: no cluster
  object, no Redis key, no file. Exit code 0 only when the last line is READY.
  The dashboard admin token is read from the cluster secret, used for one GET, and never printed.

.PARAMETER Context
  Must be exactly k3d-kubeheal. Anything else is refused with exit code 2 before any external command.

.PARAMETER DashboardUrl
  Base URL of the dashboard port-forward (default http://localhost:8500).

.PARAMETER GrafanaUrl
  Base URL of the Grafana port-forward (default http://localhost:3000).
#>
param(
    [string]$Context = 'k3d-kubeheal',
    [string]$DashboardUrl = 'http://localhost:8500',
    [string]$GrafanaUrl = 'http://localhost:3000'
)

if ($Context -cne 'k3d-kubeheal') {
    Write-Output 'REFUSING: this script only runs against k3d-kubeheal'
    exit 2
}

$ErrorActionPreference = 'Continue'
$KubeContext = 'k3d-kubeheal'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$LockFile = Join-Path $RepoRoot 'docs\kubeheal\CLUSTER_LOCK.md'
$Namespaces = @('dev', 'prod', 'staging')
$ContainLimit = 3
$PatchLimit = 10
$Streams = @(
    @{ Stream = 'kubeheal.health.events';   Group = 'fusion' },
    @{ Stream = 'kubeheal.security.events'; Group = 'fusion' },
    @{ Stream = 'kubeheal.actions';         Group = 'fusion' },
    @{ Stream = 'kubeheal.exec';            Group = 'executor' }
)
$Checks = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Name, [ValidateSet('PASS', 'FAIL', 'WARN')][string]$Status, [string]$Detail, [string]$Hint = '')
    $Checks.Add([pscustomobject]@{ Name = $Name; Status = $Status; Detail = $Detail; Hint = $Hint })
    Write-Host ('[{0}] {1,-34} {2}' -f $Status, $Name, $Detail)
    if ($Status -ne 'PASS' -and $Hint) { Write-Host ('       fix: {0}' -f $Hint) }
}

function Invoke-Native {
    # Runs one external command and returns Code and Text. Never throws.
    param([string]$Exe, [string[]]$CmdArgs)
    try {
        $raw = & $Exe @CmdArgs 2>&1
        $code = $LASTEXITCODE
        $text = (($raw | ForEach-Object { "$_" }) -join "`n").Trim()
        return [pscustomobject]@{ Code = $code; Text = $text }
    }
    catch {
        return [pscustomobject]@{ Code = 127; Text = $_.Exception.Message }
    }
}

function Invoke-Kube {
    param([string[]]$KubeArgs)
    Invoke-Native -Exe 'kubectl' -CmdArgs (@('--context', $KubeContext) + $KubeArgs)
}

function Invoke-Redis {
    param([string[]]$RedisArgs)
    Invoke-Kube -KubeArgs (@('-n', 'kubeheal', 'exec', 'redis-0', '--', 'redis-cli', '--no-auth-warning') + $RedisArgs)
}

function Compress-Text {
    param([string]$Text)
    return [regex]::Replace([string]$Text, '\s+', ' ')
}

function ConvertFrom-JsonSafe {
    param([string]$Text)
    if (-not $Text) { return $null }
    try { return ($Text | ConvertFrom-Json) } catch { return $null }
}

function Get-Lines {
    param([string]$Text)
    if (-not $Text) { return @() }
    return @($Text -split "`r?`n")
}

function Read-GroupInfo {
    # Parses the raw XINFO GROUPS reply (alternating field and value lines) into one record per group.
    param([string]$Text, [string]$Group)
    $lines = Get-Lines $Text
    $groups = @()
    $cur = $null
    $i = 0
    while ($i -lt $lines.Count) {
        $key = $lines[$i].Trim()
        if ($key -in @('name', 'pending', 'lag') -and ($i + 1) -le $lines.Count) {
            $val = if (($i + 1) -lt $lines.Count) { $lines[$i + 1].Trim() } else { '' }
            if ($key -eq 'name') { $cur = [ordered]@{ name = $val; pending = ''; lag = '' }; $groups += , $cur }
            elseif ($cur) { $cur[$key] = $val }
            $i += 2
        }
        else { $i += 1 }
    }
    return ($groups | Where-Object { $_.name -eq $Group } | Select-Object -First 1)
}

Write-Host ('KubeHeal preflight, context {0}, {1}' -f $KubeContext, (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
Write-Host 'Read-only: this script changes nothing.'
Write-Host ''

# 1. Docker daemon
$r = Invoke-Native -Exe 'docker' -CmdArgs @('info', '--format', '{{.ServerVersion}}')
if ($r.Code -eq 0 -and $r.Text) {
    Add-Check '01 Docker daemon' 'PASS' ("reachable, server version {0}" -f $r.Text.Split("`n")[0])
}
else {
    Add-Check '01 Docker daemon' 'FAIL' ("not reachable: {0}" -f (Compress-Text $r.Text)) 'start Docker Desktop and wait until `docker info` answers'
}

# 2. k3d cluster kubeheal
$r = Invoke-Native -Exe 'k3d' -CmdArgs @('cluster', 'list', '-o', 'json')
$cluster = $null
$list = ConvertFrom-JsonSafe $r.Text
if ($r.Code -eq 0 -and $null -ne $list) { $cluster = @($list) | Where-Object { $_.name -eq 'kubeheal' } | Select-Object -First 1 }
if ($cluster -and $null -eq $cluster.serversCount -and $cluster.nodes) {
    # Older k3d output has no counts: derive them from the node list.
    $srv = @($cluster.nodes | Where-Object { $_.role -eq 'server' })
    $agt = @($cluster.nodes | Where-Object { $_.role -eq 'agent' })
    $cluster | Add-Member -NotePropertyName serversCount -NotePropertyValue $srv.Count -Force
    $cluster | Add-Member -NotePropertyName serversRunning -NotePropertyValue @($srv | Where-Object { $_.State.Running }).Count -Force
    $cluster | Add-Member -NotePropertyName agentsCount -NotePropertyValue $agt.Count -Force
    $cluster | Add-Member -NotePropertyName agentsRunning -NotePropertyValue @($agt | Where-Object { $_.State.Running }).Count -Force
}
if (-not $cluster) {
    Add-Check '02 k3d cluster kubeheal' 'FAIL' 'cluster kubeheal not found' 'check `k3d cluster list`; the demo cluster must be named kubeheal'
}
elseif ($null -eq $cluster.serversCount -and -not $cluster.nodes) {
    Add-Check '02 k3d cluster kubeheal' 'FAIL' 'unrecognised k3d JSON: neither serversCount nor nodes present' 'compare with `k3d cluster list -o json` and update this check'
}
elseif ([int]$cluster.serversRunning -lt 1 -or [int]$cluster.serversRunning -ne [int]$cluster.serversCount -or [int]$cluster.agentsRunning -ne [int]$cluster.agentsCount) {
    Add-Check '02 k3d cluster kubeheal' 'FAIL' ("not fully running: servers {0}/{1}, agents {2}/{3}" -f $cluster.serversRunning, $cluster.serversCount, $cluster.agentsRunning, $cluster.agentsCount) 'start the stopped nodes with `k3d cluster start kubeheal`'
}
else {
    Add-Check '02 k3d cluster kubeheal' 'PASS' ("running, servers {0}/{1}, agents {2}/{3}" -f $cluster.serversRunning, $cluster.serversCount, $cluster.agentsRunning, $cluster.agentsCount)
}

# 3. All pods Running and Ready (Completed Jobs are fine)
$r = Invoke-Kube @('get', 'pods', '-A', '-o', 'json')
$pods = ConvertFrom-JsonSafe $r.Text
if ($r.Code -ne 0 -or $null -eq $pods) {
    Add-Check '03 Pods Running and Ready' 'FAIL' ("cannot list pods: {0}" -f (Compress-Text $r.Text)) 'check that the context answers: kubectl --context k3d-kubeheal get nodes'
}
else {
    $bad = @()
    $total = 0
    foreach ($p in @($pods.items)) {
        $total++
        $ref = '{0}/{1}' -f $p.metadata.namespace, $p.metadata.name
        $phase = [string]$p.status.phase
        if ($phase -eq 'Succeeded') { continue }
        $cs = @($p.status.containerStatuses)
        $readyN = @($cs | Where-Object { $_.ready -eq $true }).Count
        if ($phase -eq 'Running' -and $cs.Count -gt 0 -and $readyN -eq $cs.Count) { continue }
        $bad += ('{0} ({1}, ready {2}/{3})' -f $ref, $phase, $readyN, $cs.Count)
    }
    if ($total -eq 0) { Add-Check '03 Pods Running and Ready' 'FAIL' 'no pods found in any namespace' 'check that the context answers: kubectl --context k3d-kubeheal get nodes' }
    elseif ($bad.Count -eq 0) { Add-Check '03 Pods Running and Ready' 'PASS' ("{0} pods, all Running and Ready or Completed" -f $total) }
    else { Add-Check '03 Pods Running and Ready' 'FAIL' ("not Running and Ready: {0}" -f ($bad -join '; ')) 'inspect with: kubectl --context k3d-kubeheal get pods -A, wait for rollouts, then re-run' }
}

# 4. Inference pods answer /readyz with 200
$r = Invoke-Kube @('-n', 'kubeheal', 'get', 'pods', '-o', 'json')
$kpods = ConvertFrom-JsonSafe $r.Text
$inference = @()
if ($null -ne $kpods) { $inference = @(@($kpods.items) | Where-Object { $_.metadata.name -like 'kubeheal-inference-*' -and $_.status.phase -eq 'Running' }) }
if ($inference.Count -lt 2) {
    Add-Check '04 Inference /readyz' 'FAIL' ("expected 2 running inference pods, found {0}" -f $inference.Count) 'check: kubectl --context k3d-kubeheal -n kubeheal get pods | grep inference'
}
else {
    $answers = @()
    $allOk = $true
    $pyCode = "import urllib.request as u;print(u.urlopen('http://127.0.0.1:8000/readyz',timeout=5).status)"
    foreach ($p in $inference) {
        $e = Invoke-Kube @('-n', 'kubeheal', 'exec', $p.metadata.name, '--', 'python', '-c', $pyCode)
        $status = ($e.Text -split "`n" | Select-Object -Last 1)
        if ($e.Code -ne 0 -or $status -ne '200') { $allOk = $false }
        $answers += ('{0}={1}' -f $p.metadata.name, $(if ($e.Code -eq 0) { $status } else { 'no answer' }))
    }
    if ($allOk) { Add-Check '04 Inference /readyz' 'PASS' ($answers -join ', ') }
    else { Add-Check '04 Inference /readyz' 'FAIL' ($answers -join ', ') 'wait for the models to load, then re-run; logs: kubectl --context k3d-kubeheal -n kubeheal logs <pod>' }
}

# 5. Global mode is test
$r = Invoke-Kube @('-n', 'kubeheal', 'get', 'configmap', 'kubeheal-mode', '-o', 'jsonpath={.data.mode}')
if ($r.Code -eq 0 -and $r.Text -eq 'test') { Add-Check '05 Mode (kubeheal-mode)' 'PASS' 'mode = test' }
else { Add-Check '05 Mode (kubeheal-mode)' 'FAIL' ("mode = '{0}', expected test" -f $r.Text) 'return the kill switch to test (dashboard kill switch with the admin token, or use reset_demo.ps1, see its help)' }

# 6. Redis consumer groups: lag 0 and pending 0
$problems = @()
$parts = @()
foreach ($s in $Streams) {
    $r = Invoke-Redis @('XINFO', 'GROUPS', $s.Stream)
    $g = if ($r.Code -eq 0) { Read-GroupInfo -Text $r.Text -Group $s.Group } else { $null }
    if (-not $g) { $problems += ('{0}: group {1} not found ({2})' -f $s.Stream, $s.Group, (Compress-Text $r.Text)); continue }
    $parts += ('{0}/{1} pending {2} lag {3}' -f $s.Stream, $s.Group, $g.pending, $(if ($g.lag -ne '') { $g.lag } else { 'nil' }))
    if ($g.pending -ne '0') { $problems += ('{0}/{1}: pending {2}, expected 0' -f $s.Stream, $s.Group, $g.pending) }
    if ($g.lag -ne '0') { $problems += ('{0}/{1}: lag {2}, expected 0' -f $s.Stream, $s.Group, $(if ($g.lag -ne '') { $g.lag } else { 'nil' })) }
}
if ($problems.Count -eq 0) { Add-Check '06 Redis consumer groups' 'PASS' ($parts -join '; ') }
else { Add-Check '06 Redis consumer groups' 'FAIL' ($problems -join '; ') 'wait until the agents have consumed their streams, or check agent logs; leave the groups in place' }

# 7. Circuit breaker counts (fail only when a count has reached its limit)
$problems = @()
$parts = @()
foreach ($ns in $Namespaces) {
    $r = Invoke-Redis @('ZCARD', "kubeheal:cbw:contain:$ns")
    $n = 0
    if ($r.Code -eq 0 -and $r.Text -match '^\d+$') { $n = [int]$r.Text } else { $problems += ("contain/{0}: cannot read ({1})" -f $ns, (Compress-Text $r.Text)) }
    $parts += ('contain/{0} {1} of {2}' -f $ns, $n, $ContainLimit)
    if ($n -ge $ContainLimit) { $problems += ('contain/{0}: {1} of {2} per hour, limit reached' -f $ns, $n, $ContainLimit) }
}
$r = Invoke-Redis @('--scan', '--pattern', 'kubeheal:cbw:patch:*')
$patchKeys = @(Get-Lines $r.Text | Where-Object { $_ -like 'kubeheal:cbw:patch:*' })
foreach ($k in $patchKeys) {
    $z = Invoke-Redis @('ZCARD', $k)
    $n = 0
    if ($z.Code -eq 0 -and $z.Text -match '^\d+$') { $n = [int]$z.Text } else { $problems += ("patch/{0}: cannot read ({1})" -f $k.Substring('kubeheal:cbw:patch:'.Length), (Compress-Text $z.Text)) }
    $short = $k.Substring('kubeheal:cbw:patch:'.Length)
    $parts += ('patch/{0} {1} of {2}' -f $short, $n, $PatchLimit)
    if ($n -ge $PatchLimit) { $problems += ('patch/{0}: {1} of {2} per hour, limit reached' -f $short, $n, $PatchLimit) }
}
if ($patchKeys.Count -eq 0) { $parts += ('workload breaker keys 0 (limit {0} each)' -f $PatchLimit) }
if ($problems.Count -eq 0) { Add-Check '07 Circuit breakers' 'PASS' ($parts -join '; ') }
else { Add-Check '07 Circuit breakers' 'FAIL' (($problems -join '; ') + ' [' + ($parts -join '; ') + ']') 'wait for the one-hour window to expire; never clear kubeheal:cbw keys to get around a limit' }

# 8. Pending approvals (WARN when not zero). The token is never printed.
$token = ''
$r = Invoke-Kube @('-n', 'kubeheal', 'get', 'secret', 'kubeheal-dashboard-admin', '-o', 'jsonpath={.data.token}')
if ($r.Code -eq 0 -and $r.Text) {
    try { $token = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($r.Text.Trim())) } catch { $token = '' }
}
if (-not $token) {
    Add-Check '08 Pending approvals' 'WARN' 'dashboard admin token not readable from secret kubeheal-dashboard-admin, count unknown' 'check that the secret exists in namespace kubeheal'
}
else {
    try {
        $resp = Invoke-RestMethod -Uri ($DashboardUrl.TrimEnd('/') + '/api/approvals') -Headers @{ Authorization = "Bearer $token" } -TimeoutSec 10
        $ids = @(@($resp.pending) | ForEach-Object { $_.incident_id })
        $count = if ($null -ne $resp.count) { [int]$resp.count } else { $ids.Count }
        if ($count -eq 0) { Add-Check '08 Pending approvals' 'PASS' 'count 0' }
        else { Add-Check '08 Pending approvals' 'WARN' ("count {0}: {1}" -f $count, ($ids -join ', ')) 'resolve them in the dashboard (approve or reject) before the demo; this script does not change them' }
    }
    catch {
        Add-Check '08 Pending approvals' 'WARN' ("GET /api/approvals failed: {0}" -f (Compress-Text $_.Exception.Message)) 'start the dashboard port-forward (check 09) and re-run'
    }
    $token = ''
}

# 9. Port-forwards
$dash = $DashboardUrl.TrimEnd('/') + '/health'
$graf = $GrafanaUrl.TrimEnd('/') + '/login'
$parts = @()
$problems = @()
foreach ($u in @(@{ Url = $dash; Title = 'dashboard' }, @{ Url = $graf; Title = 'grafana' })) {
    $code = 'no answer'
    try { $code = [string](Invoke-WebRequest -Uri $u.Url -UseBasicParsing -TimeoutSec 5).StatusCode } catch { if ($_.Exception.Response) { $code = [string][int]$_.Exception.Response.StatusCode } }
    $parts += ('{0} {1} -> {2}' -f $u.Title, $u.Url, $code)
    if ($code -ne '200') { $problems += ('{0} {1} -> {2}' -f $u.Title, $u.Url, $code) }
}
if ($problems.Count -eq 0) { Add-Check '09 Port-forwards' 'PASS' ($parts -join '; ') }
else {
    Add-Check '09 Port-forwards' 'FAIL' ($problems -join '; ') 'kubectl --context k3d-kubeheal -n kubeheal port-forward svc/kubeheal-dashboard 8500:5000 ; kubectl --context k3d-kubeheal -n monitoring port-forward svc/monitoring-grafana 3000:80'
}

# 10. Helm release
$r = Invoke-Native -Exe 'helm' -CmdArgs @('--kube-context', $KubeContext, '-n', 'kubeheal', 'list', '-o', 'json')
$rel = $null
$hl = ConvertFrom-JsonSafe $r.Text
if ($r.Code -eq 0 -and $null -ne $hl) { $rel = @($hl) | Where-Object { $_.name -eq 'kubeheal' } | Select-Object -First 1 }
if ($rel -and $rel.status -eq 'deployed') { Add-Check '10 Helm release kubeheal' 'PASS' ("deployed, revision {0}" -f $rel.revision) }
elseif ($rel) { Add-Check '10 Helm release kubeheal' 'FAIL' ("status {0}, revision {1}, expected deployed" -f $rel.status, $rel.revision) 'inspect: helm --kube-context k3d-kubeheal -n kubeheal history kubeheal' }
else { Add-Check '10 Helm release kubeheal' 'FAIL' ("release kubeheal not found in namespace kubeheal ({0})" -f (Compress-Text $r.Text)) 'inspect: helm --kube-context k3d-kubeheal -n kubeheal list' }

# 11. Scratch objects left over from scripted runs
$found = @()
$unreadable = @()
foreach ($ns in $Namespaces) {
    $r = Invoke-Kube @('-n', $ns, 'get', 'deployments,services,persistentvolumeclaims', '-o', 'json')
    $j = ConvertFrom-JsonSafe $r.Text
    if ($r.Code -ne 0 -or $null -eq $j) { $unreadable += $ns; continue }
    foreach ($o in @($j.items)) {
        $lab = $o.metadata.labels
        $scripted = $false
        if ($lab) { $scripted = ($null -ne $lab.PSObject.Properties['kubeheal.io/scripted']) -or ($null -ne $lab.PSObject.Properties['kubeheal.io/f3-run']) }
        if ($scripted -or ([string]$o.metadata.name -cmatch '^(f3-|f5-scripted-|f7-scripted-|f10-scripted-)')) { $found += ('{0}/{1}/{2}' -f $ns, ([string]$o.kind).ToLower(), $o.metadata.name) }
    }
}
if ($unreadable.Count -gt 0) { Add-Check '11 No scratch objects' 'WARN' ("could not list namespaces: {0}" -f ($unreadable -join ', ')) 'check access to the namespaces' }
elseif ($found.Count -gt 0) { Add-Check '11 No scratch objects' 'WARN' ("scripted objects present: {0}" -f ($found -join ', ')) 'run reset_demo.ps1 (dry run first), then re-run this script' }
else { Add-Check '11 No scratch objects' 'PASS' 'no scratch Deployment, Service or PVC (kubeheal.io/scripted or f3-run marker, or an f3-, f5-scripted-, f7-scripted-, f10-scripted- name) in dev, prod, staging' }

# 12. Cluster lock file
if (-not (Test-Path -LiteralPath $LockFile)) {
    Add-Check '12 Cluster lock' 'WARN' 'docs/kubeheal/CLUSTER_LOCK.md not found' 'check with the cluster owner who holds the cluster'
}
else {
    $text = Get-Content -LiteralPath $LockFile -Raw
    $state = ''
    $m = [regex]::Match($text, '(?im)^\W*status\W*:?\W*([A-Za-z_-]+)')
    if ($m.Success) { $state = $m.Groups[1].Value.ToUpper() }
    else {
        $all = [regex]::Matches($text, '\b(LOCKED|RELEASED|HELD)\b')
        if ($all.Count -gt 0) { $state = $all[$all.Count - 1].Value }
    }
    if ($state -eq 'RELEASED') { Add-Check '12 Cluster lock' 'PASS' 'CLUSTER_LOCK.md says RELEASED' }
    else { Add-Check '12 Cluster lock' 'WARN' ("CLUSTER_LOCK.md state is '{0}', expected RELEASED" -f $(if ($state) { $state } else { 'unknown' })) 'ask the cluster owner to release the lock before the demo' }
}

Write-Host ''
$failed = @($Checks | Where-Object { $_.Status -eq 'FAIL' })
$warned = @($Checks | Where-Object { $_.Status -eq 'WARN' })
Write-Host ('Summary: {0} pass, {1} warn, {2} fail' -f @($Checks | Where-Object { $_.Status -eq 'PASS' }).Count, $warned.Count, $failed.Count)
if ($failed.Count -eq 0) {
    Write-Output 'READY'
    exit 0
}
$problem = ($failed | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Detail }) -join ' | '
Write-Output ('NOT READY: ' + $problem)
exit 1
