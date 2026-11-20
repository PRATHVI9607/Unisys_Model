# KubeHeal live demo script (about 15 minutes, examiners)

All commands run in PowerShell from the repo root `C:\My_projects_1\cLOUD\Unisys_Model`. Cluster context is `k3d-kubeheal` only, never `hybrid-demo` ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md)). All minutes are planned estimates, not measurements. LIVE-TESTED statuses describe runs of 2026-11-19; any rebuild or restart since then voids them, so rehearse once.

## Rules for the whole demo

- Mode stays `test`. The only exceptions are announced enforce windows (parts 5 and 7). Before each one say out loud: "we are entering an enforce window, an independent dead-man switch is armed".
- Dead-man switch: `demo/scripts/deadman_test_mode.ps1` (exists). Start it in a second terminal before the window; the run id must be 32 lowercase hex characters:
  `pwsh -NoProfile -File .\demo\scripts\deadman_test_mode.ps1 -RunId ([guid]::NewGuid().ToString('N')) -AfterSeconds 300`
  Exception: `F10/scripted_canary_run.py` (part 7) starts its own dead-man, so do not start a second one for it (`docs/kubeheal/demo-evidence/F10/scripted_canary_run.py`).
- Between every part, read the mode back and confirm it is `test`:
  `kubectl --context k3d-kubeheal -n kubeheal get configmap kubeheal-mode -o jsonpath='{.data.mode}'`
- Never show or type the dashboard admin token on screen. Never read the Secret `kubeheal-containment-hmac` (show its name only).

## Pre-demo checklist (do it before the examiners arrive)

| Item | State |
|---|---|
| `docs/kubeheal/demo/preflight.ps1` (written by another agent) | PENDING, not in the repo when this file was written. Use it once it exists. |
| `docs/kubeheal/demo/reset_demo.ps1` (written by another agent) | PENDING, same. Do not invent what it does; read it first. |
| Runbook preflight (cluster up, pods Ready, Helm release, mode `test`) | Use the five lines in [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) section "Common preflight". |
| Mode is `test` and no one else uses the cluster | Runbook F3 preflight step 1 and 2. |
| HPA at baseline 2/2 | `kubectl --context k3d-kubeheal -n kubeheal get hpa kubeheal-inference -o wide` (`hpa_load.ps1` waits for it, [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F11). |
| Exactly one Running `prod` victim-app pod | Required by the D-5 runner ([D5_REPLAY.md](../D5_REPLAY.md)). |
| Executor image has the HMAC code (both counts non-zero) | The two `kubectl ... exec deploy/executor -- grep -c ...` lines in [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F3 preflight. |
| Staging containment breaker not used up (real containments are limited per namespace per hour) | `kubectl --context k3d-kubeheal -n kubeheal exec redis-0 -- redis-cli ZRANGE kubeheal:cbw:contain:staging 0 -1 WITHSCORES` ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F3 preflight step 0). |
| Port-forwards open: dashboard `kubectl --context k3d-kubeheal -n kubeheal port-forward svc/kubeheal-dashboard 8500:5000`, Grafana `kubectl --context k3d-kubeheal -n monitoring port-forward svc/monitoring-grafana 3000:80` | [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F5 and F11. |
| Admin token ready in your clipboard or password manager, not on screen | Dashboard approve and kill switch need it (`docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/21_approvals_page_snapshot.txt`). |
| Evidence tabs open for fallbacks (listed per part below) | |

## Part to evidence folder

| Part | Topic | Evidence folder |
|---|---|---|
| 1 | What KubeHeal is | `docs/kubeheal/ARCHITECTURE.md` (no live evidence) |
| 2 | Dashboard and Grafana tour | `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/` |
| 3 | Kill switch in test mode | `docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/` |
| 4 | The brain: D-5 replay | `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/` |
| 5 | The guards: full containment | `docs/kubeheal/demo-evidence/F3/` (2026-11-12 and 2026-11-13) |
| 6 | The guardrails | `docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/` |
| 7 | Drift fix and p99 rollback | `docs/kubeheal/demo-evidence/F10/`, plus `docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/` for the baseline |
| 8 | HPA load test | `docs/kubeheal/demo-evidence/F11/` |
| 9 | Honest wrap-up | `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md`, `docs/kubeheal/demo-evidence/F13/` |

Time budget (planned): part 1 = 1.0, part 2 = 2.0, part 3 = 1.5, part 4 = 1.5, part 5 = 2.0, part 6 = 2.0, part 7 = 2.0, part 8 = 2.0, part 9 = 1.0. Total 15.0 minutes.

---

## Part 1. What KubeHeal is (1.0 min)

**Status:** TALK ONLY, no live step and nothing to test.

**Do:** Show the diagram in [ARCHITECTURE.md](../ARCHITECTURE.md) (render the mermaid block, or open the file).

**Audience sees:** The five-stage pipeline: Health Agent and Security Agent feed two scoring services, Fusion decides, the Executor is the only writer, and every step lands in an append-only ledger shown in the dashboard ([ARCHITECTURE.md](../ARCHITECTURE.md)).

**Say:** KubeHeal watches a Kubernetes cluster for two kinds of trouble, configuration drift that hurts a service and ransomware-like behaviour in a pod. It scores what it sees with two models, a decision policy decides, and only one component, the Executor, is allowed to change anything. A kill switch decides whether the Executor really writes or only says what it would have done.

**Honest caveat:** The same file lists what is "planned or not fully verified" (production topology, snapshots on real storage, multi-replica failover, end-to-end action latency). Mention that this is a k3d demo cluster, not production.

**Fallback:** The diagram in [ARCHITECTURE.md](../ARCHITECTURE.md) is the evidence; if rendering fails, read the "Implemented boundaries" list aloud.

---

## Part 2. Dashboard and Grafana tour (2.0 min)

**Status:** LIVE-TESTED 2026-11-19, `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/RESULT.md`, verdict PASS (read-only; Grafana checked through its API, the browser screenshot was not taken).

**Do:** Dashboard (port-forward from the checklist):
1. Open `http://localhost:8500/approvals`: point at the Kill switch card (current mode `test`), the mode history table, the incident list.
2. Open `http://localhost:8500/incidents/inc-20261111-064007-dc7779a4`: timeline and the "no rolling-snapshot freeze is held" card.
3. Open `http://localhost:8500/baseline-candidates`.
Grafana: open `http://localhost:3000`, log in yourself off screen, open the dashboard "KubeHeal Overview" (7 panels, list in `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/33_grafana_kubeheal_panels.txt`). Show "Available KubeHeal replicas" and "Model requests in flight". Do not dwell on "Queue depth and stream lag".

**Audience sees:** Mode `test (dry run, no cluster writes)`, a history table, an incident list with `none` and `rejected` statuses, an incident page whose score and chain fields read "not available" because that old incident only holds one escalation record (`health_model_unavailable`); the baseline page loads; Grafana health `ok`, dashboard `kubeheal-overview` with 7 panels (`docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/RESULT.md`). Counts and pending items on screen will differ from the 2026-11-19 tour because later parts added incidents; do not quote old counts.

**Say:** This is the operator view. The top shows the kill switch is in test mode, which means a dry run with no cluster writes. Every incident has a ledger timeline, and Grafana shows the health of KubeHeal itself.

**Honest caveat:** The panel "Queue depth and stream lag" can never show data, because the two metrics are defined but no agent sets them (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 6). Rate panels are empty until something happens, so come back to Grafana after parts 3 and 4. Several UI rough edges are open, for example the Target line says "pod not available" for Deployment-level incidents and the admin token must be pasted on every page (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` findings 14 and 15). The old incident `inc-20261111-064007-dc7779a4` is view only: it has no approve or reject control (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 2).

**Fallback:** Screenshots and snapshot in `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/`: `20_dashboard_approvals.png`, `22_incident_064007.png`, `23_baseline_candidates.png`, `21_approvals_page_snapshot.txt`; Grafana panel list `33_grafana_kubeheal_panels.txt`; an older Grafana screenshot `docs/kubeheal/demo-evidence/F11/grafana-f11-2026-11-13.png`.

---

## Part 3. Kill switch in test mode (1.5 min)

**Status:** LIVE-TESTED 2026-11-19, `docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md`, verdict PASS.

**Do:**
```powershell
kubectl --context k3d-kubeheal -n kubeheal get configmap kubeheal-mode -o jsonpath='{.data.mode}'
pwsh -ExecutionPolicy Bypass -File .\demo\scripts\demo.ps1 -Action status
pwsh -ExecutionPolicy Bypass -File .\demo\scripts\demo.ps1 -Action drift -ObserveSeconds 30 -ProbeSeconds 30
pwsh -ExecutionPolicy Bypass -File .\demo\scripts\demo.ps1 -Action status
```
(The `-Action drift` command line is copied from [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F10; the script asserts mode `test` and restores the CPU values itself.)
**PRESENTER CLICK:** on `http://localhost:8500/approvals` find the new `human_patch` incident, open it and click Approve (paste the admin token off screen). In test mode this is a dry run. Do NOT click "Switch to enforce" in this part.

**Audience sees:** The script injects CPU 50m/50m into `prod/victim-app` and restores it (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/21_drift_run.txt`). Fusion records `human_patch`, `dry_run=true`, an `approval_requested` entry. After the approval the Executor ledger shows `request_accepted`, `plan`, `blocked patch_deployment` and the line `DRY RUN: would have PATCH prod/victim-app (patch_deployment)` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/24_ledger_after_approval.jsonl`). The Deployment is unchanged afterwards apart from the two patches the script itself made (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/31_before_after.diff`).

**Say:** In test mode the whole chain runs, sense, score, decide, record, but the Executor stops at the gate and writes "would have patched". I will show you the Deployment is untouched. Switching to enforce is a deliberate, logged act and we will only do it in announced windows.

**Honest caveat:** Fusion chose a human decision, not an automatic patch, so the Executor entries exist only because we approved (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md` caveat 2). Reason: every idle workload carries a standing Security risk of 0.45, above the 0.4 ceiling for a health-only automatic patch, so the demo uses the human approval path (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` findings 17 and 27). The 2026-11-19 PASS ran before the prod baseline image was promoted. At that time the plan listed image fields as drifted (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md` caveat 1). After promotion, with the script reverting CPU before the Executor plans, the outcome may instead be an escalation like `escalated:no_drift_at_fields`, seen for the dev case in `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`. That has NOT been re-run, so rehearse; either result still means no write. Also each restart writes a "not available -> test" mode_change entry (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 7).

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md`, `24_ledger_after_approval.jsonl`, `31_before_after.diff`, `32_no_kubeheal_writes_checks.txt`. Unit evidence only (not live): `tests/test_killswitch.py` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/12_killswitch_tests.txt`).

---

## Part 4. The brain: the D-5 replay (1.5 min)

**Status:** LIVE-TESTED 2026-11-19, `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md`, verdict PASS.

**Do:** First check the Security Agent pods are Ready (a previous run rolls all of them, `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 12): `kubectl --context k3d-kubeheal -n kubeheal get pods`. Then:
```powershell
Get-Content tests/fixtures/falco/ransomware_pv_encrypt_new_rules.jsonl
.venv\Scripts\python.exe scripts\d5_replay_runner.py --timeout-s 120
```
(both lines copied from [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F2; the runner requires mode `test` and `FALCO_MODE=auto`, [D5_REPLAY.md](../D5_REPLAY.md)). Optionally open the new incident page at `http://localhost:8500/incidents/<incident_id printed by the runner>`.

**Audience sees:** Two printed records and a cleanup line (`docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/30_runner_output.txt`). Security event: `syscall_source=replay`, `deployment=victim-app`, `owner_resolved=true`, `model_scored=true`, `sec_label=ransomware`, `sec_prediction_set=["ransomware"]`, `sec_risk=0.95`, model `security-5.0.0-c6fa12d8`. Fusion action: `auto_contain`, `dry_run=true`, `outcome=queued_for_executor`. Final line "Cleanup verified: FALCO_MODE=auto, replay mount removed, kill switch remains test". In the ledger: `DRY RUN: would have CONTAIN prod/victim-app-<pod> (request_freeze, forensic_snapshot, create_quarantine_policy, label_pod)` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md`). Run takes about 30 seconds (runner window 14:48:19Z to 14:48:49Z, same file).

**Say:** This is a recorded attack trace, not a live attack. The real Security Agent turns it into features, the real model scores it as ransomware, Fusion decides to contain, and the Executor says what it would have done. Nothing is changed because we are in test mode.

**Honest caveat:** The trace is a hand-written fixture, not a Falco capture; times and process id are synthetic, which is why the causal chain shows an attack onset on 2026-11-10 and an odd "T+" gap ([D5_REPLAY.md](../D5_REPLAY.md), `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/30_runner_output.txt`). Replay events are forced to dry run by design. Fusion's `confidence` of 1.14 is an adjusted score from the policy, not a probability (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 11). Sense is replayed because Falco is absent from this cluster. The runner restarts all three Security Agent pods, so there is a short sensing gap on every node (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 12). A "would have" entry is not a performed containment.

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md`, `30_runner_output.txt`, `40_ledger.jsonl`, `54_after_checks.txt`; older rerun `docs/kubeheal/demo-evidence/F3/10_d5_rerun.txt`. Offline fallback is `python -m pytest tests/test_d5_replay_runner.py -q`, but do not present unit output as a Security event ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F2).

---

## Part 5. The guards: full containment (2.0 min)

**Status:** PENDING. No `live-test-2026-11-19` RESULT.md covers it yet; the owner's later step fills it. Older evidence: F3 on 2026-11-12 and a demo-image rerun on 2026-11-13 (`docs/kubeheal/demo-evidence/F3/README.md`). Re-check this status line and replace it with the new RESULT.md path and verdict once it exists.

**Do:** Announce the enforce window, then (commands from [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F3; use a new `F3_NAME` every attempt):
```powershell
kubectl --context k3d-kubeheal -n kubeheal get configmap kubeheal-mode -o jsonpath='{.data.mode}'
$env:F3_NAME = "f3-scratch-<new suffix>"
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F3/f3_window.py prep
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F3/f3_window.py rehearse
# second terminal, BEFORE the window: the dead-man command from "Rules for the whole demo"
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F3/f3_window.py window
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F3/ledger_dump.py <incident_id from the window output>
kubectl --context k3d-kubeheal -n staging get deployment,pod,job,pvc,volumesnapshot,networkpolicy -o wide
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F3/f3_window.py cleanup
```
Run `cleanup` only after reading the targets it prints. After `window`, read the mode back: it must be `test`. No click is required for the containment itself: Fusion decides automatically in the window. **If** the incident page shows a held SnapshotFreeze card, releasing it is an admin click with a written reason; that control has never been exercised live (F8 marks it FALLBACK, [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F8), so do not click it on stage.

**Audience sees (from the 2026-11-12 and 2026-11-13 runs, not yet re-run today):** `prep` plus `rehearse` print "DRY RUN: would have CONTAIN ...". The window prints the mode switch seen in the Executor, both Fusion pods and the Security Agent, then action lines `auto_contain`, `executed_contain ... contained`, `restore_requested`, `executed_restore ... restored` (`docs/kubeheal/demo-evidence/F3/80_enforce_window_attempt3.txt`, [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F3). Ledger order: freeze confirmed, forensic snapshot, quarantine policy, pod labelled, scale to zero, restore PVC from the snapshot taken before T0, image pinned, scale back, entropy check, quarantine lifted, `restored` (`F3/81_attempt3_ledger.jsonl`, 42 entries). Measured once, 2026-11-13: enforce window 38 seconds, restored volume holds only `clean_1.txt` to `clean_5.txt`, 0 high-entropy files (`F3/README.md`, raw `F3/98_demo_image_victim_enforce_window_2026-11-13.txt`, `F3/99_demo_image_victim_ledger_2026-11-13.jsonl`).

**Say:** Now the real thing, in an announced enforce window with a second, independent switch ready to force test mode. A scripted alert goes in, and from there everything is real: Fusion decides, the Executor freezes the pod through a signed request, takes a forensic snapshot, quarantines it, restores the volume from a snapshot taken before the attack and checks it is clean. Then mode goes back to test.

**Honest caveat:** The alert is scripted, because Falco is absent; the model fields are copied from the real D-5 event, so Sense is not exercised (`DEMO_RUNBOOK.md` F3 "What is real and what is scripted"). The scratch workload lives in `staging`, because the dev tier multiplier cannot reach the automatic threshold (same section). The standing 0.45 Security risk does not matter here because the scripted event carries its own risk of 0.95, but it is the reason a normal idle workload never auto-patches (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 27). Real automatic containments are rate-limited per namespace by a circuit breaker; a fourth in an hour is escalated to a human instead ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F3 preflight step 0, `docs/kubeheal/demo-evidence/F3/88_hmac_requests_and_breaker.txt`). k3d only, one run is not a performance claim, and the drift path after a restore (re-baselining) was not checked.

**Fallback:** `docs/kubeheal/demo-evidence/F3/README.md`, `80_enforce_window_attempt3.txt`, `81_attempt3_ledger.jsonl`, `86_state_diff_attempt3.txt`, and the demo-image pair `98_..._enforce_window_2026-11-13.txt` and `99_..._ledger_2026-11-13.jsonl`.

---

## Part 6. The guardrails: HMAC, tampered and stale requests, invalid requests, M2 to human (2.0 min)

**Status:** LIVE-TESTED 2026-11-19. HMAC: `docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/RESULT.md` PASS. Invalid requests: `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT.md` PASS (4 cases) and `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT_stale_and_uid.md` PASS (stale and mismatched UID, 6 of 6 refused live). M2 and policy gates: `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md` PASS.

**Do:** Confirm mode is `test` first, and that no enforce window is open (the signed freeze request is real, [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F4).
```powershell
kubectl --context k3d-kubeheal -n kubeheal get secret kubeheal-containment-hmac -o name
.\.venv\Scripts\python.exe scripts\containment_hmac_smoke.py --timeout-s 60
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F6/f6_signed_invalid_requests.py
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F6/f6_signed_stale_and_uid_requests.py
.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F7/scripted_m2_gate_run.py prod victim-app
```
(The first two lines are from [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F4, the invalid-request runners are named in `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT.md` and `RESULT_stale_and_uid.md`, the M2 runner and its arguments in `docs/kubeheal/demo-evidence/F7/scripted_m2_gate_run.py`.) The M2 run leaves one pending approval for `prod/victim-app`; **optional PRESENTER CLICK:** reject it on `http://localhost:8500/approvals` (admin token off screen) so the list stays clean. Order on stage if time is short: smoke, then M2, then the invalid-request runners.

**Audience sees:** HMAC smoke prints three lines: signed `status=dry_run reason=mode_test: nothing was written`, unsigned `status=refused reason=invalid_hmac`, tampered `status=refused reason=invalid_hmac`, then "Cleanup verified" (`docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/30_smoke_output.txt`). Invalid requests: bad namespace, unknown action `wipe`, missing pod UID, protected namespace, stale (`expired`) and mismatched pod UID (`pod_uid_mismatch`) are each refused with `frozen=0` and a valid response signature (`docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT_stale_and_uid.md`). M2: the runner output shows a human decision `human_patch` whose rationale reads "prediction set is not exactly one label (health_set=['degraded', 'benign'], ...) ... Human approval required", while the twin with a one-label set gives `auto_patch` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/62_attempt2_ledger_inc-20261119-151729-3958c737.jsonl`).

**Say:** Every containment request is signed with a key that is separate from the Redis password. An unsigned or modified request is refused, and so is an old request replayed later, or one naming the wrong pod. The last check shows the model can be unsure: when its prediction set has two labels, the policy refuses to act automatically and asks a human.

**Honest caveat:** All inputs are scripted and labelled `scripted: true`; this proves the guardrails, not model quality (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`). The calm Security response in the M2 case is scripted; with live state victim-app cannot auto-patch from the score path at all, because of the standing 0.45 risk (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md` caveat 1, `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 17). The first M2 attempts missed the gate for exactly that reason and are disclosed in the same RESULT.md. Refusals are proven by signed results and agent logs, not by ledger entries (`docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT.md`). The smoke is in `test` mode, so no applied freeze is shown here; the applied freeze is part 5.

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/30_smoke_output.txt` and `51_after_checks.txt`; `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/30_runner_output.txt` and `80_ext_runner_output.txt`; `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`, `61_m2_attempt2_output.json`, `30_runner_output.json`.

---

## Part 7. Drift fix with approval, plus the p99 rollback (2.0 min)

**Status:** PENDING. No `live-test-2026-11-19` RESULT.md says PASS for an enforce-mode drift heal or a p99 rollback; the owner's later step fills it. Related and already PASS: `docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md` (baseline promotion; its "CPU drift check" row shows the dry-run plan now lists only the two CPU fields, no image rollback). Older evidence: `docs/kubeheal/demo-evidence/F10/README.md` (2026-11-13).

**Do:** Procedure TO BE FILLED BY THE OWNER once the live step exists; do not improvise it on stage. Known building blocks only:
- Drift trigger in test mode: `pwsh -ExecutionPolicy Bypass -File .\demo\scripts\demo.ps1 -Action drift -ObserveSeconds 30 -ProbeSeconds 30`. It refuses to run outside `test` and restores the CPU values in its `finally`, so by itself it cannot leave drift in place for an approval inside an enforce window (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md` caveat 1; `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md` caveat 2). No existing script holds the drift while a human approves in enforce.
- Rollback on bad p99: `.venv\Scripts\python.exe docs/kubeheal/demo-evidence/F10/scripted_canary_run.py`. It requires mode `test` at start, switches to enforce itself, starts its own dead-man (600 seconds) and returns to `test` (`docs/kubeheal/demo-evidence/F10/scripted_canary_run.py`). The 2026-11-13 window ran 14:10:13Z to 14:12:54Z (`docs/kubeheal/demo-evidence/F10/F10_scripted_run_30de436bd53a4ceebb89b2586414bb18.txt`), so budget more than the 2.0 minutes live or show the recorded run.
- **PRESENTER OR EXAMINER CLICK:** approving a drift patch in an enforce window means clicking Approve on `http://localhost:8500/approvals` with the admin token, inside an announced window with the dead-man armed ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F5). Automatic patching cannot fire for victim-app (see caveat), so a human click is always needed.

**Audience sees (recorded evidence, 2026-11-13, not re-run today):** Canary heal: dev scratch Deployment drifted to CPU 10m/50m, patched back, kept after three windows; p99 before patch 778.23 ms, then 496.11, 497.69 and 496.09 ms; Executor result `patched_kept`. Bad-p99 rollback: prod scratch p99 495.21 ms before and 4,407.69 ms in window 1; result `rolled_back:window 1: http_p99_latency_ms worse: 4407.688293090404 > 495.2149812739342`; prior CPU 100m/500m read back (`docs/kubeheal/demo-evidence/F10/README.md`).

**Say:** When a configuration drifts, KubeHeal does not just undo it. It proposes the smallest patch, a human approves it, the Executor patches one field and then watches latency and CPU throttling. If latency gets worse, it rolls the change back by itself and tells a human.

**Honest caveat:** The p99 rollback evidence uses scripted, PVC-free scratch Deployments and scripted requests through the Executor stream; Prometheus supplied the real p99 and throttle samples (`docs/kubeheal/demo-evidence/F10/README.md`). It is not victim-app, and not re-run on 2026-11-19. Automatic patching cannot fire for any idle workload because every one holds a Security risk of 0.45 above the 0.4 ceiling, so the demo uses the human approval path (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` findings 17 and 27). Baselines for dev and prod victim-app were promoted by a scripted trigger with a real owner approval; the live Health Agent would never have proposed them (`docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md` caveat 1). Executor patches also reset `maxUnavailable` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md` caveat 5). Dry-run versus enforce: the earlier drift walkthrough was dry run only (`docs/kubeheal/demo-evidence/F10/F10_drift_walkthrough_2026-11-13.md`).

**Fallback:** `docs/kubeheal/demo-evidence/F10/README.md`, `F10_scripted_run_30de436bd53a4ceebb89b2586414bb18.txt`, `F10_canary_ledger_metrics.json`, `deadman_30de436bd53a4ceebb89b2586414bb18.txt`; for the baseline `docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md`.

---

## Part 8. HPA load test (2.0 min)

**Status:** PENDING. No `live-test-2026-11-19` RESULT.md covers it; the owner's later step fills it. Older evidence: the clean rerun of 2026-11-13 in `docs/kubeheal/demo-evidence/F11/README.md`.

**Do:** Mode must be `test` (the script checks it twice, `demo/scripts/hpa_load.ps1`), so run this after any enforce window has closed.
```powershell
kubectl --context k3d-kubeheal -n kubeheal get hpa kubeheal-inference -o wide
pwsh -ExecutionPolicy Bypass -File .\demo\scripts\hpa_load.ps1 -Vus 32 -DurationSeconds 90 -SampleSeconds 10 -ScaleDownWaitSeconds 330
```
(copied from [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F11). Narrate the printed `HPA before load`, `HPA during load` and `HPA immediately after load` lines. In Grafana `http://localhost:3000` open "KubeHeal Overview" and show "Available KubeHeal replicas" and "Model requests in flight". The whole script took 12 minutes 29 seconds in the evidence run, including waiting for the baseline and the scale-down (`docs/kubeheal/demo-evidence/F11/README.md`), so it cannot finish inside this slot. Start it, narrate the load stage, move on to part 9, and show the scale-down from the evidence or the live lines if they arrive. No click needed.

**Audience sees (from the recorded clean run, not from this live run unless it completes):** 32 virtual users for 90 seconds, 113,873/113,873 checks passed, 0 failed requests, median 24.03 ms, p95 37.9 ms, HPA 2 to 8 to 2 (`docs/kubeheal/demo-evidence/F11/README.md`); Grafana screenshot `docs/kubeheal/demo-evidence/F11/grafana-f11-2026-11-13.png`.

**Say:** The scoring services scale on request queue depth. We hit them with synthetic load and the autoscaler adds replicas, then removes them when the load stops. This tests the scoring tier only, not the full incident pipeline.

**Honest caveat:** One clean run is not a performance guarantee. Five warm-up requests are included in the counts, and two earlier runs had 12 first-second connection refusals that are retained as failed evidence, with a cause that is not proven (`docs/kubeheal/demo-evidence/F11/README.md`). The Grafana panel "Queue depth and stream lag" never shows data (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 6), so use the replicas panel and the script's HPA lines instead. The load is synthetic scoring traffic; the HPA test says nothing about incident-handling latency (`docs/kubeheal/DEMO_RUNBOOK.md` F11).

**Fallback:** `docs/kubeheal/demo-evidence/F11/hpa-run-2026-11-13-clean-warmup.txt`, `F11/grafana-f11-2026-11-13.png`, `F11/README.md`; P11 run in `docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md`.

---

## Part 9. Honest wrap-up (1.0 min)

**Status:** TALK ONLY, no live step.

**Do:** Open `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` and scroll the findings table; keep `docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md` ready for the "not measured" table.

**Audience sees:** A findings list that records what did not work as hoped, each with an evidence path and status (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md`).

**Say:** What is proven: the guard rails, the kill switch, the signed containment channel and a replayed attack through to a dry-run decision. What is not: detection of a real attack, because Falco is absent and our attack data is partly synthetic, and no action latency or recovery numbers beyond a few runs. Our own tests found design gaps, for example an idle workload always scores 0.45 Security risk, so a human approves every patch, and we have listed them rather than hide them.

**Honest caveat:** Replayed trace and scripted alert (Falco absent); the standing 0.45 Security risk of every idle workload means automatic patching cannot fire and the demo uses the human approval path (`docs/kubeheal/demo-evidence/live-test-2026-11-19/08-security-045/REPORT.md`); scripted triggers for baseline and policy cases (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md`); dry run versus enforce was shown only in announced windows. Not measured: RPO/RTO, per-stage timing, comparison baselines, FP32 versus FP16, and the scenario matrix (`docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md`).

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` and `docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md`.
