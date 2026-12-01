<#
.SYNOPSIS
  Runs one part of the KubeHeal live demo exactly as DEMO_SCRIPT.md describes it. Run from anywhere:
  .\docs\kubeheal\demo\demo.ps1 -Part 4

.DESCRIPTION
  Runs only against the k3d-kubeheal context (anything else is refused with exit code 2 before any command).
  Each part prints plain-English progress lines, runs the committed runners unchanged, asks you to click only
  where a human click is the point ("CLICK NOW:" with the URL, then it waits for Enter), and ends with one line:
  "PART N: PASS" or "PART N: use fallback: <file>". With -Fallback it only prints the saved evidence files for
  that part and runs nothing against the cluster.

  Parts 2, 3, 4, 6 and 8 run in kill-switch mode test and refuse to start if the mode is not test. Parts 5 and 7
  open an announced enforce window: the cluster lock file is set, an independent dead-man switch
  (demo/scripts/deadman_test_mode.ps1) is armed first, the window is logged, and mode is read back as test at the
  end. The dashboard admin token is read inside the Python helper and is never printed. The HMAC Secret is never read.

  Part 7 never retries a rollback by itself: if the Executor rolls the heal back (for example for a missing metric)
  the part ends with "use fallback" and a line explaining that the canary refuses to keep a change it cannot verify.
  The p99 rollback (F10 scripted run) is always shown from the saved 2026-11-13 evidence, not run live.

.PARAMETER Part
  2 to 8, as in DEMO_SCRIPT.md (part 1 and part 9 are talk only).

.PARAMETER Fallback
  Print the saved evidence for the part and run nothing against the cluster.

.PARAMETER Context
  Must be exactly k3d-kubeheal.

.PARAMETER DashboardUrl
  Dashboard port-forward base URL (default http://localhost:8500).

.PARAMETER NoPause
  Skip the "press Enter" waits (for rehearsing the script itself; a click part then cannot be completed).
#>
param(
    [string]$Context = 'k3d-kubeheal',
    [int]$Part = 0,
    [switch]$Fallback,
    [string]$DashboardUrl = 'http://localhost:8500',
    [switch]$NoPause
)

if ($Context -cne 'k3d-kubeheal') {
    Write-Output 'REFUSING: this script only runs against k3d-kubeheal'
    exit 2
}

$ErrorActionPreference = 'Continue'
$KubeContext = 'k3d-kubeheal'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$Py = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$Helpers = Join-Path $PSScriptRoot 'demo_helpers.py'
$LockFile = Join-Path $RepoRoot 'docs\kubeheal\CLUSTER_LOCK.md'
$StateFile = Join-Path ([System.IO.Path]::GetTempPath()) 'kubeheal_demo_state.json'
$LT = 'docs/kubeheal/demo-evidence/live-test-2026-11-19'
$EV = 'docs/kubeheal/demo-evidence'
$DriftNs = 'prod'; $DriftDeployment = 'victim-app'

# Saved evidence per part: the first file is the one named in "use fallback".
$FallbackFiles = @{
    2 = @("$LT/01-tour/RESULT.md", "$LT/01-tour/20_dashboard_approvals.png", "$LT/01-tour/22_incident_064007.png", "$LT/01-tour/23_baseline_candidates.png", "$EV/F11/grafana-f11-2026-11-13.png")
    3 = @("$LT/02-killswitch/RESULT.md", "$LT/02-killswitch/24_ledger_after_approval.jsonl", "$LT/12-dry-run/32_part3_variant_ledger.json")
    4 = @("$LT/03-d5-replay/RESULT.md", "$LT/03-d5-replay/30_runner_output.txt", "$LT/03-d5-replay/40_ledger.jsonl")
    5 = @("$LT/09-containment/RESULT.md", "$EV/F3/README.md", "$EV/F3/99_demo_image_victim_ledger_2026-11-13.jsonl")
    6 = @("$LT/06-policy-gates/RESULT.md", "$LT/04-hmac/30_smoke_output.txt", "$LT/05-invalid-requests/RESULT_stale_and_uid.md")
    7 = @("$EV/F10/README.md", "$LT/12-dry-run/RESULT.md", "$LT/12-dry-run/80_part7_ledger.json", "$LT/10-human-heal/RESULT.md")
    8 = @("$LT/13-hpa-load/RESULT.md", "$LT/13-hpa-load/31_grafana_available_replicas.png", "$EV/F11/README.md", "$EV/F11/grafana-f11-2026-11-13.png")
}

function Say { param([string]$Message) Write-Host ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) }

function Invoke-Kube {
    # The only place kubectl is called: every call passes --context k3d-kubeheal. Never throws.
    param([string[]]$KubeArgs)
    try {
        $raw = & kubectl --context $KubeContext @KubeArgs 2>&1
        $code = $LASTEXITCODE
        return [pscustomobject]@{ Code = $code; Text = ((($raw | ForEach-Object { "$_" }) -join "`n").Trim()) }
    }
    catch { return [pscustomobject]@{ Code = 127; Text = $_.Exception.Message } }
}

function Invoke-Py {
    # Runs a committed Python runner from the repo root, streams its output and returns the text and exit code.
    param([string[]]$PyArgs, [hashtable]$ExtraEnv = @{})
    Push-Location $RepoRoot
    $saved = @{}
    try {
        $env:PYTHONPATH = $RepoRoot
        foreach ($k in $ExtraEnv.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $ExtraEnv[$k]) }
        $lines = New-Object System.Collections.Generic.List[string]
        & $Py @PyArgs 2>&1 | ForEach-Object { $s = "$_"; $lines.Add($s); Write-Host $s }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($lines -join "`n") }
    }
    finally {
        foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
        Pop-Location
    }
}

function Invoke-Helper {
    param([string[]]$HelperArgs)
    $r = Invoke-Py -PyArgs (@($Helpers) + $HelperArgs)
    return $r
}

function Get-Mode { return (Invoke-Kube @('-n', 'kubeheal', 'get', 'configmap', 'kubeheal-mode', '-o', 'jsonpath={.data.mode}')).Text }

function Assert-TestMode {
    $m = Get-Mode
    if ($m -ne 'test') {
        Say ("REFUSING: the kill switch is '{0}', this part needs 'test' first." -f $(if ($m) { $m } else { 'unreadable' }))
        Write-Host ('PART {0}: use fallback: {1}' -f $Part, $FallbackFiles[$Part][0])
        exit 3
    }
    Say 'Kill switch reads test (dry run): nothing can be written to the cluster by KubeHeal until we say so.'
}

function Wait-Enter {
    param([string]$Prompt)
    if ($NoPause) { Say "(NoPause) skipped wait: $Prompt"; return }
    [void](Read-Host $Prompt)
}

function Get-RunDir {
    $d = Join-Path $RepoRoot ('docs\kubeheal\demo-evidence\demo-runs\' + (Get-Date -Format 'yyyyMMdd-HHmm'))
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Set-Lock {
    param([string]$State)
    Set-Content -LiteralPath $LockFile -Value ("CLUSTER LOCK {0} demo.ps1 part {1} {2}" -f $State, $Part, (Get-Date -Format 'o'))
}

function Start-DeadMan {
    param([string]$RunDir, [int]$Seconds)
    $rid = [guid]::NewGuid().ToString('N')
    $log = Join-Path $RunDir ("deadman-part$Part.txt")
    $dm = Join-Path $RepoRoot 'demo\scripts\deadman_test_mode.ps1'
    Start-Process pwsh -WindowStyle Hidden -ArgumentList '-NoProfile', '-File', $dm, '-RunId', $rid, '-AfterSeconds', "$Seconds" -RedirectStandardOutput $log | Out-Null
    Start-Sleep -Seconds 3
    $started = (Test-Path $log) -and ((Get-Content $log -ErrorAction SilentlyContinue) -match 'DEAD-MAN START')
    Say ("Independent dead-man switch armed for {0} s (run {1}); it forces test mode if this window ever outlives its time." -f $Seconds, $rid)
    if (-not $started) { Say 'WARNING: the dead-man log did not show START yet'; }
    return [pscustomobject]@{ RunId = $rid; Log = $log }
}

function Read-State { if (Test-Path $StateFile) { return (Get-Content $StateFile -Raw | ConvertFrom-Json) } else { return [pscustomobject]@{} } }
function Write-State { param($Obj) ($Obj | ConvertTo-Json) | Set-Content -LiteralPath $StateFile }

function Show-FallbackAndExit {
    param([string]$Why)
    if ($Why) { Say $Why }
    Write-Host ('PART {0}: use fallback: {1}' -f $Part, $FallbackFiles[$Part][0])
    exit 1
}

function Complete-Pass { Write-Host ('PART {0}: PASS' -f $Part); exit 0 }

function Set-DriftCpu {
    param([string]$Request, [string]$Limit)
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        $json = '[{"op":"replace","path":"/spec/template/spec/containers/0/resources/requests/cpu","value":"' + $Request + '"},{"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/cpu","value":"' + $Limit + '"}]'
        [System.IO.File]::WriteAllText($tmp, $json)
        return (Invoke-Kube @('-n', $DriftNs, 'patch', 'deployment', $DriftDeployment, '--type=json', '--patch-file', $tmp))
    }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

function Get-VictimCpu {
    $r = Invoke-Kube @('-n', $DriftNs, 'get', 'deployment', $DriftDeployment, '-o', 'jsonpath={.spec.template.spec.containers[0].resources.requests.cpu}/{.spec.template.spec.containers[0].resources.limits.cpu}')
    return $r.Text
}

# ------------------------------------------------------------------ part runners

function Invoke-Part2 {
    Assert-TestMode
    Say 'Part 2: dashboard and Grafana tour. Read only; we only check each page answers.'
    $ok = $true
    foreach ($p in @('approvals', 'incidents/inc-20261111-064007-dc7779a4', 'baseline-candidates')) {
        $url = ($DashboardUrl.TrimEnd('/') + '/' + $p)
        try { $c = (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 10).StatusCode } catch { $c = 0 }
        Say ("page {0} answered {1}" -f $url, $c)
        if ($c -ne 200) { $ok = $false }
    }
    try { $g = (Invoke-RestMethod -Uri 'http://localhost:3000/api/health' -TimeoutSec 10).database } catch { $g = 'unreachable' }
    Say ("Grafana health: {0}" -f $g)
    if ($g -ne 'ok') { $ok = $false }
    if (-not $ok) { Show-FallbackAndExit 'A page did not answer: check the port-forwards, or use the saved screenshots.' }
    Say 'CLICK NOW: look at the pages in your browser, in this order.'
    Write-Host "  1. $DashboardUrl/approvals  (Kill switch card says test, mode history, incident list)"
    Write-Host "  2. $DashboardUrl/incidents/inc-20261111-064007-dc7779a4  (ledger timeline, no freeze held)"
    Write-Host "  3. $DashboardUrl/baseline-candidates"
    Write-Host '  4. http://localhost:3000  (log in yourself, off screen) then the dashboard KubeHeal Overview'
    Wait-Enter 'Press Enter when you have shown all four'
    Complete-Pass
}

function Invoke-Part3 {
    Assert-TestMode
    Say 'Part 3: kill switch in test mode. We hold a CPU drift on prod/victim-app, approve the fix in the dashboard, and show that it is only a dry run.'
    $snap = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'kubeheal_demo_p3_known.json')
    [void](Invoke-Helper @('approvals-snapshot', $snap))
    $orig = Get-VictimCpu
    Say ("Current victim-app CPU request/limit: {0}" -f $orig)
    $origReq, $origLim = $orig.Split('/')
    if (-not $origReq -or -not $origLim) { $origReq = '100m'; $origLim = '500m' }
    try {
        Say 'Injecting the drift: CPU request and limit 50m on prod/victim-app (a one-field change that probes will not notice).'
        [void](Set-DriftCpu '50m' '50m')
        Say 'Waiting for Fusion to ask a human (this is the real Health Agent and Fusion chain, no script decides)...'
        $r = Invoke-Helper @('wait-new-approval', $snap, "$DriftNs/$DriftDeployment", '150')
        if ($r.Code -ne 0) { Show-FallbackAndExit 'No approval request appeared in time.' }
        $incident = ($r.Text -split "`n")[-1].Trim()
        Say "Fusion raised a human_patch approval: $incident"
        Say 'CLICK NOW: approve it. This is test mode, so the click is a dry run.'
        Write-Host "  Open $DashboardUrl/approvals, find $incident, paste the admin token (off screen), click Approve."
        Wait-Enter 'Press Enter after you clicked Approve'
        $found = $false
        for ($i = 0; $i -lt 8 -and -not $found; $i++) {
            $l = Invoke-Helper @('ledger', $incident, 'DRY RUN: would have PATCH')
            if ($l.Code -eq 0) { $found = $true } else { Start-Sleep -Seconds 4 }
        }
        if ($found) { Say 'The ledger says: DRY RUN: would have PATCH prod/victim-app. The Executor stopped at the kill-switch gate.' }
    }
    finally {
        Say ("Putting the CPU back to {0}/{1}." -f $origReq, $origLim)
        [void](Set-DriftCpu $origReq $origLim)
        [void](Invoke-Helper @('reject-new', $snap, 'demo part 3 cleanup: drift reverted by the presenter'))
    }
    $now = Get-VictimCpu
    Say ("victim-app CPU now {0}, mode {1}" -f $now, (Get-Mode))
    if ($found -and $now -eq "$origReq/$origLim" -and (Get-Mode) -eq 'test') { Complete-Pass }
    Show-FallbackAndExit 'The dry-run line was not seen, or the state did not return to normal.'
}

function Invoke-Part4 {
    Assert-TestMode
    Say 'Part 4: the brain. A recorded (hand-written) ransomware trace is replayed into the real Security Agent; the real model scores it; Fusion decides; the Executor only says what it would do.'
    $r = Invoke-Py @('scripts\d5_replay_runner.py', '--timeout-s', '120')
    $t = $r.Text
    $ev = [regex]::Match($t, 'sec-\d{8}-\d{6}-\d+-victim-app-[a-z0-9]+-[a-z0-9]+').Value
    $label = [regex]::Match($t, '"sec_label": "(\w+)"').Groups[1].Value
    $risk = [regex]::Match($t, '"sec_risk": "([\d.]+)"').Groups[1].Value
    $action = [regex]::Match($t, '"action_type": "(\w+)"').Groups[1].Value
    Say ("Security Agent scored the replay: label {0}, risk {1}. Fusion decided: {2}, dry run." -f $label, $risk, $action)
    if ($ev) { $st = Read-State; $st | Add-Member -NotePropertyName sec_event -NotePropertyValue $ev -Force; Write-State $st; Say "Remembered the scored event for part 5: $ev" }
    if ($r.Code -eq 0 -and $t -match 'Cleanup verified' -and $action -eq 'auto_contain' -and $t -match '"dry_run": "?true') { Complete-Pass }
    Show-FallbackAndExit 'The replay did not finish cleanly.'
}

function Invoke-Part5 {
    Assert-TestMode
    $st = Read-State
    $src = $st.sec_event
    if (-not $src) { Say 'Part 5 needs the scored event from part 4. Run part 4 first.'; Show-FallbackAndExit '' }
    $name = 'f3-demo-' + (Get-Date -Format 'HHmm')
    $envs = @{ F3_NAME = $name; F3_SOURCE_EVENT = $src }
    $runner = 'docs\kubeheal\demo-evidence\F3\f3_window.py'
    Say "Part 5: full containment on a scratch workload ($name) in staging. Falco is absent, so the alert is scripted; everything after it is real."
    Say 'Step 1: create the scratch workload and take the clean snapshot before the attack.'
    $r = Invoke-Py @($runner, 'prep') $envs
    if ($r.Code -ne 0) { Show-FallbackAndExit 'prep failed.' }
    Say 'Step 2: rehearse in test mode: the same alert, nothing is written.'
    $r = Invoke-Py @($runner, 'rehearse') $envs
    if ($r.Code -ne 0 -or $r.Text -notmatch 'DRY RUN: would have CONTAIN') { Show-FallbackAndExit 'The rehearsal did not show the dry-run containment.' }
    Say 'Step 3: ENFORCE WINDOW. Say out loud: we are entering an enforce window, an independent dead-man switch is armed.'
    $runDir = Get-RunDir
    Set-Lock 'HELD'
    $out = ''; $code = 1
    try {
        $dm = Start-DeadMan $runDir 300
        $r = Invoke-Py @($runner, 'window') $envs
        $out = $r.Text; $code = $r.Code
    }
    finally {
        $m = Get-Mode
        if ($m -ne 'test') { Say "Mode is '$m', forcing test through the kill-switch API is the dead-man's job; waiting for it."; Start-Sleep -Seconds 20; $m = Get-Mode }
        Say ("Enforce window over. Kill switch reads {0}." -f $m)
        Set-Lock 'RELEASED'
    }
    $inc = [regex]::Matches($out, 'incident=(inc-[0-9a-z-]+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Last 1
    $restored = $out -match 'executed_restore .*outcome=restored'
    if ($restored) { Say 'Result: contained, then restored from the snapshot taken before the attack.' }
    $entries = 0; $clean = $false
    if ($inc) {
        $d = Invoke-Py @('docs\kubeheal\demo-evidence\F3\ledger_dump.py', $inc)
        $entries = @($d.Text -split "`n" | Where-Object { $_ -like '{*' }).Count
        $clean = $d.Text -match '"clean":true'
        Say ("Ledger for {0}: {1} entries; entropy check clean: {2}" -f $inc, $entries, $clean)
    }
    Say 'The restored volume holds only the clean files:'
    [void](Invoke-Kube @('-n', 'staging', 'rollout', 'status', "deployment/$name", '--timeout=60s'))
    $ls = Invoke-Kube @('-n', 'staging', 'exec', "deploy/$name", '--', 'ls', '/data')
    Write-Host $ls.Text
    Say 'Note: a SnapshotFreeze is now held on the scratch volume. Part 7 releases it in its window (or release it on the incident page); reset_demo.ps1 refuses to run while it is held.'
    if ($code -eq 0 -and $restored -and $entries -ge 40 -and $clean -and (Get-Mode) -eq 'test') { Complete-Pass }
    Show-FallbackAndExit 'The containment chain did not complete as expected.'
}

function Invoke-Part6 {
    Assert-TestMode
    Say 'Part 6: the guardrails. Signed and unsigned requests, invalid requests, and the model being unsure (M2).'
    $snap = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'kubeheal_demo_p6_known.json')
    [void](Invoke-Helper @('approvals-snapshot', $snap))
    $s = Invoke-Kube @('-n', 'kubeheal', 'get', 'secret', 'kubeheal-containment-hmac', '-o', 'name')
    Say ("The signing key lives in Secret {0} (name only, never its value)." -f $s.Text)
    $ok = $true
    Say 'Check 1: signed request is accepted (dry run), unsigned and tampered are refused.'
    $r = Invoke-Py @('scripts\containment_hmac_smoke.py', '--timeout-s', '60')
    if ($r.Code -ne 0 -or $r.Text -notmatch 'signed: status=dry_run' -or $r.Text -notmatch 'unsigned: status=refused reason=invalid_hmac' -or $r.Text -notmatch 'tampered: status=refused reason=invalid_hmac' -or $r.Text -notmatch 'Cleanup verified') { $ok = $false }
    Say 'Check 2: four invalid requests (bad namespace, unknown action, missing pod id, protected namespace) are refused.'
    $r = Invoke-Py @('docs\kubeheal\demo-evidence\F6\f6_signed_invalid_requests.py')
    foreach ($p in @('refused bad_namespace', 'refused bad_action', 'refused bad_pod_uid', 'refused namespace_protected')) { if ($r.Text -notmatch $p) { $ok = $false } }
    if ($r.Code -ne 0) { $ok = $false }
    Say 'Check 3: an old (stale) request and a request naming the wrong pod are refused.'
    $r = Invoke-Py @('docs\kubeheal\demo-evidence\F6\f6_signed_stale_and_uid_requests.py')
    if ($r.Code -ne 0 -or $r.Text -notmatch 'refused expired' -or $r.Text -notmatch 'refused pod_uid_mismatch') { $ok = $false }
    Say 'Check 4: when the model prediction set has two labels, the policy asks a human instead of acting (M2).'
    $r = Invoke-Py @('docs\kubeheal\demo-evidence\F7\scripted_m2_gate_run.py', 'prod', 'victim-app')
    $m2 = $null
    try { $m2 = ($r.Text -split "`n" | Select-Object -Last 1) | ConvertFrom-Json } catch { $m2 = $null }
    if ($null -eq $m2 -or $m2.live_chain.decision.decision -ne 'human_patch' -or $m2.twin_single_label_prod.decision -ne 'auto_patch') { $ok = $false }
    else { Say ("M2: with two labels the decision is {0}; the same event with one label would be {1}." -f $m2.live_chain.decision.decision, $m2.twin_single_label_prod.decision) }
    [void](Invoke-Helper @('reject-new', $snap, 'demo part 6 cleanup: scripted M2 case'))
    if ($ok -and (Get-Mode) -eq 'test') { Complete-Pass }
    Show-FallbackAndExit 'At least one guardrail check did not give the expected answer.'
}

function Invoke-Part7 {
    Assert-TestMode
    Say 'Part 7: drift fix with a human approval, then the p99 safety net. This part opens an announced enforce window.'
    $snap = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'kubeheal_demo_p7_known.json')
    [void](Invoke-Helper @('approvals-snapshot', $snap))
    $held = Invoke-Helper @('held-freezes')
    $freezeKey = 'none'; $freezeInc = ''
    $fl = @($held.Text -split "`n" | Where-Object { $_ -like 'kubeheal:snapfreeze:*' })
    if ($fl.Count -gt 0) { $freezeKey, $freezeInc = ($fl[0] -split '\s+')[0, 1]; Say "A snapshot freeze from part 5 is held on $freezeKey (incident $freezeInc); you can release it in the same window." }
    $orig = Get-VictimCpu
    $origReq, $origLim = $orig.Split('/')
    if (-not $origReq -or -not $origLim) { $origReq = '100m'; $origLim = '500m' }
    $runDir = Get-RunDir
    $trafficPids = @()
    $result = ''; $kept = $false; $incident = ''
    Set-Lock 'HELD'
    try {
        Say 'Injecting the drift (CPU 50m/50m) and starting traffic first, so the canary has a real "before" reading.'
        [void](Set-DriftCpu '50m' '50m')
        foreach ($i in 1, 2) {
            $p = Start-Process -FilePath $Py -ArgumentList @((Join-Path $RepoRoot 'demo\scripts\verify_health_queries.py'), '--namespace', 'prod', '--seconds', '480') -WorkingDirectory $RepoRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runDir "traffic$i.txt") -Environment @{ PYTHONPATH = $RepoRoot }
            $trafficPids += $p.Id
        }
        $ready = $false
        for ($i = 0; $i -lt 12 -and -not $ready; $i++) {
            Start-Sleep -Seconds 15
            $c = Invoke-Py @('docs\kubeheal\demo\check_before_reading.py')
            if ($c.Code -eq 0) { $ready = $true }
        }
        if (-not $ready) { Show-FallbackAndExit 'The before reading never became real (throttle above 1 percent plus a p99 series); not opening a window.' }
        $r = Invoke-Helper @('wait-new-approval', $snap, "$DriftNs/$DriftDeployment", '120')
        if ($r.Code -ne 0) { Show-FallbackAndExit 'No approval request appeared in time.' }
        $incident = ($r.Text -split "`n")[-1].Trim()
        Say "Fusion asked a human to approve the patch: $incident"
        Say 'ENFORCE WINDOW. Say out loud: we are entering an enforce window, an independent dead-man switch is armed.'
        $dm = Start-DeadMan $runDir 420
        $winLog = Join-Path $runDir 'window-part7.txt'
        $win = Start-Process -FilePath $Py -ArgumentList @($Helpers, 'window', $incident, $freezeKey, '360') -WorkingDirectory $RepoRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput $winLog -Environment @{ PYTHONPATH = $RepoRoot }
        Start-Sleep -Seconds 8
        Say ("Window log: " + ((Get-Content $winLog -ErrorAction SilentlyContinue) -join ' | '))
        Say 'CLICK NOW: approve the patch (within about 3 minutes).'
        Write-Host "  1. Open $DashboardUrl/approvals, find $incident, paste the admin token (off screen), click Approve."
        if ($freezeInc) { Write-Host "  2. Optional: open $DashboardUrl/incidents/$freezeInc, type a reason of at least 10 characters, click Release snapshot freeze." }
        Wait-Enter 'Press Enter after you clicked'
        Say 'Waiting for the Executor to finish its canary (about 3 minutes) and for the window to close by itself...'
        [void]$win.WaitForExit(400000)
        Say ("Window log: " + ((Get-Content $winLog -ErrorAction SilentlyContinue) -join ' | '))
        for ($i = 0; $i -lt 10 -and -not $result; $i++) {
            $l = Invoke-Helper @('ledger', $incident)
            if ($l.Text -match 'patched_kept') { $result = 'patched_kept'; $kept = $true }
            elseif ($l.Text -match 'rolled_back[^\r\n]*') { $result = $Matches[0] }
            elseif ($l.Text -match 'escalated[^\r\n]*') { $result = $Matches[0] }
            else { Start-Sleep -Seconds 5 }
        }
    }
    finally {
        foreach ($tp in $trafficPids) { Stop-Process -Id $tp -Force -ErrorAction SilentlyContinue }
        $now = Get-VictimCpu
        if ($now -ne "$origReq/$origLim") { Say ("Reverting victim-app CPU from {0} to {1}/{2}." -f $now, $origReq, $origLim); [void](Set-DriftCpu $origReq $origLim) }
        [void](Invoke-Helper @('reject-new', $snap, 'demo part 7 cleanup: drift handled, duplicate approvals'))
        Say ("Kill switch reads {0}." -f (Get-Mode))
        Set-Lock 'RELEASED'
    }
    if ($kept) {
        Say 'Result: patched_kept. The Executor patched one field, watched three windows, and the p99 got better, so it kept the change.'
        Say 'The p99 rollback is shown from the saved run of 2026-11-13: p99 rose from 495.21 ms to 4,407.69 ms and the patch was rolled back in window 1 (F10/README.md).'
        if ((Get-Mode) -eq 'test') { Complete-Pass }
    }
    elseif ($result -match 'missing') {
        Say 'Result: rolled back because a metric could not be read. This is the fail-safe: the canary refuses to keep a change it cannot verify (FINDINGS 34).'
    }
    elseif ($result) { Say "Result: $result" }
    Show-FallbackAndExit 'Show the saved rollback evidence (F10/README.md, 4,407.69 ms, rolled back in window 1).'
}

function Invoke-Part8 {
    Assert-TestMode
    Say 'Part 8: HPA load test on the scoring tier (synthetic load, test mode, about 7 to 12 minutes in total). Start it, narrate the load stage, show the scale-down when it arrives.'
    Say 'CLICK NOW (optional, while it runs): open Grafana http://localhost:3000, KubeHeal Overview, panel "Available KubeHeal replicas".'
    $runDir = Get-RunDir
    $log = Join-Path $runDir 'hpa-load-part8.txt'
    $lines = New-Object System.Collections.Generic.List[string]
    & pwsh -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'demo\scripts\hpa_load.ps1') -Vus 32 -DurationSeconds 90 -SampleSeconds 10 -ScaleDownWaitSeconds 330 2>&1 |
        ForEach-Object { $s = "$_"; $lines.Add($s); if ($s -match 'HPA|checks|http_req_duration|http_req_failed|WARM-UP|Refusing') { Write-Host $s } }
    $t = $lines -join "`n"
    # Evidence is saved only after secret values are redacted (scripts/evidence_redact.py); never unredacted.
    $redacted = $t | & $Py (Join-Path $RepoRoot 'scripts\evidence_redact.py')
    if ($LASTEXITCODE -eq 0) { Set-Content -LiteralPath $log -Value ($redacted -join "`n") }
    else { Set-Content -LiteralPath $log -Value 'log not saved: evidence redaction failed' }
    $checks = [regex]::Match($t, 'checks\.+:\s+([\d.]+)%\s+(\d+) out of (\d+)')
    $failed = [regex]::Match($t, 'http_req_failed\.+:\s+([\d.]+)%')
    $peak = ([regex]::Matches($t, 'desired=(\d+)') | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Maximum).Maximum
    $last = ([regex]::Matches($t, 'current=(\d+) desired=(\d+)') | Select-Object -Last 1)
    Say ("Checks passed: {0} of {1}; failed requests: {2} percent; HPA peak desired replicas: {3}; last reading: current {4}." -f $checks.Groups[2].Value, $checks.Groups[3].Value, $failed.Groups[1].Value, $peak, $last.Groups[1].Value)
    if ($checks.Success -and $checks.Groups[1].Value -eq '100.00' -and $failed.Groups[1].Value -eq '0.00' -and $peak -ge 4 -and $last.Groups[1].Value -eq '2' -and (Get-Mode) -eq 'test') { Complete-Pass }
    Show-FallbackAndExit 'The load run did not show 100 percent checks and a scale up and back down.'
}

# ------------------------------------------------------------------ dispatch

if ($Part -lt 2 -or $Part -gt 8) {
    Write-Output 'usage: .\docs\kubeheal\demo\demo.ps1 -Part N [-Fallback]   (N = 2 to 8; parts 1 and 9 are talk only)'
    exit 2
}

if ($Fallback) {
    Write-Host ("PART {0} FALLBACK: show these saved files (nothing is run against the cluster):" -f $Part)
    foreach ($f in $FallbackFiles[$Part]) { Write-Host ("  {0}" -f $f) }
    Write-Host ('PART {0}: use fallback: {1}' -f $Part, $FallbackFiles[$Part][0])
    exit 0
}

Say ("demo.ps1 part {0}, context {1}" -f $Part, $KubeContext)
switch ($Part) {
    2 { Invoke-Part2 }
    3 { Invoke-Part3 }
    4 { Invoke-Part4 }
    5 { Invoke-Part5 }
    6 { Invoke-Part6 }
    7 { Invoke-Part7 }
    8 { Invoke-Part8 }
}
