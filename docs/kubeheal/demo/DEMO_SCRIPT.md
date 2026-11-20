# KubeHeal live demo script (about 15 minutes, examiners)

All commands run in PowerShell from the repo root `C:\My_projects_1\cLOUD\Unisys_Model`. Cluster context is `k3d-kubeheal` only, never `hybrid-demo` ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md)). All minutes are planned estimates, not measurements. LIVE-OK statuses describe runs of 2026-11-19 and 2026-11-20; any rebuild or restart since then voids them, so rehearse once.

## Rules for the whole demo

- **Run each part with one command** from the repo root in PowerShell 7: `.\docs\kubeheal\demo\demo.ps1 -Part N` (N = 2 to 8). It prints plain-English progress, shows `CLICK NOW:` with the URL where you must click and waits for Enter, and ends with exactly one line: `PART N: PASS` or `PART N: use fallback: <file>`. `-Part N -Fallback` prints the saved evidence files for that part and runs nothing. It refuses any context other than `k3d-kubeheal`, refuses to start when the kill switch is not `test`, and runs the committed runners unchanged. (The older `demo\scripts\demo.ps1 -Action ...` is a different, lower-level script.)
- Enforce windows (parts 5 and 7) are handled inside `demo.ps1`: the cluster lock file is set, the independent dead-man switch is armed first, the window is logged under `docs/kubeheal/demo-evidence/demo-runs/`, and mode is read back as `test` at the end. Say out loud before each: "we are entering an enforce window, an independent dead-man switch is armed".
- Mode stays `test`. The only exceptions are the announced enforce windows of parts 5 and 7.
- Dead-man switch: `demo/scripts/deadman_test_mode.ps1`, started by `demo.ps1` itself before each window. To run it by hand: `pwsh -NoProfile -File .\demo\scripts\deadman_test_mode.ps1 -RunId ([guid]::NewGuid().ToString('N')) -AfterSeconds 300`.
- Between every part, read the mode back and confirm it is `test`:
  `kubectl --context k3d-kubeheal -n kubeheal get configmap kubeheal-mode -o jsonpath='{.data.mode}'`
- Never show or type the dashboard admin token on screen. Never read the Secret `kubeheal-containment-hmac` (show its name only).

## Pre-demo checklist (do it before the examiners arrive)

| Item | State |
|---|---|
| `pwsh -File docs\kubeheal\demo\preflight.ps1` | Read-only; prints READY or the exact problem. Run it first. |
| `pwsh -File docs\kubeheal\demo\reset_demo.ps1` | Dry run by default (prints its plan); `-Apply` removes scratch demo objects only, and refuses while a snapshot freeze is held. Run the dry run before and after the demo. |
| Runbook preflight (cluster up, pods Ready, Helm release, mode `test`) | Use the five lines in [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) section "Common preflight". |
| Mode is `test` and no one else uses the cluster | Runbook F3 preflight step 1 and 2. |
| HPA at baseline 2/2 | `kubectl --context k3d-kubeheal -n kubeheal get hpa kubeheal-inference -o wide` (`demo/scripts/hpa_load.ps1` waits for it, [DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F11). |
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

**Status:** LIVE-OK, dry run 2026-11-20 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/RESULT.md`; every page answered 200 and Grafana health was ok, the visual layout was not re-checked) and `demo.ps1 -Part 2` run PASS. Earlier PASS 2026-11-19, `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/RESULT.md`.

**Do:** `.\docs\kubeheal\demo\demo.ps1 -Part 2`. It checks the pages answer, then `CLICK NOW:` lists the four things to show: `/approvals` (Kill switch card, mode history, incident list), the old incident page `inc-20261111-064007-dc7779a4`, `/baseline-candidates`, and Grafana (log in yourself, off screen) dashboard "KubeHeal Overview" (7 panels, list in `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/33_grafana_kubeheal_panels.txt`). Show "Available KubeHeal replicas" and "Model requests in flight". Do not dwell on "Queue depth and stream lag". Press Enter at the end.

**Audience sees:** Mode `test (dry run, no cluster writes)`, a history table, an incident list with `none` and `rejected` statuses, an incident page whose score and chain fields read "not available" because that old incident only holds one escalation record (`health_model_unavailable`); the baseline page loads; Grafana health `ok`, dashboard `kubeheal-overview` with 7 panels (`docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/RESULT.md`). Counts and pending items on screen will differ from the 2026-11-19 tour because later parts added incidents; do not quote old counts.

**Say:** This is the operator view. The top shows the kill switch is in test mode, which means a dry run with no cluster writes. Every incident has a ledger timeline, and Grafana shows the health of KubeHeal itself.

**Honest caveat:** The panel "Queue depth and stream lag" can never show data, because the two metrics are defined but no agent sets them (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 6). Rate panels are empty until something happens, so come back to Grafana after parts 3 and 4. Several UI rough edges are open, for example the Target line says "pod not available" for Deployment-level incidents and the admin token must be pasted on every page (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` findings 14 and 15). The old incident `inc-20261111-064007-dc7779a4` is view only: it has no approve or reject control (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 2).

**Fallback:** Screenshots and snapshot in `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/`: `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/20_dashboard_approvals.png`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/22_incident_064007.png`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/23_baseline_candidates.png`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/21_approvals_page_snapshot.txt`; Grafana panel list `docs/kubeheal/demo-evidence/live-test-2026-11-19/01-tour/33_grafana_kubeheal_panels.txt`; an older Grafana screenshot `docs/kubeheal/demo-evidence/F11/grafana-f11-2026-11-13.png`.

---

## Part 3. Kill switch in test mode (1.5 min)

**Status:** LIVE-OK, dry run 2026-11-20 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/RESULT.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/14-demo-ps1/part3_retry.txt`); `demo.ps1 -Part 3` run PASS with the approval made through the same dashboard API (the browser click itself was not re-run). Earlier PASS 2026-11-19, `docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md`.

**Do:** `.\docs\kubeheal\demo\demo.ps1 -Part 3`. It holds a CPU drift on `prod/victim-app` (request and limit 50m), waits for Fusion to raise a `human_patch` approval, then prints `CLICK NOW:`. **PRESENTER CLICK:** on `http://localhost:8500/approvals` open the incident it names, paste the admin token off screen and click Approve (in test mode this is a dry run; do NOT click "Switch to enforce"). Press Enter. The script reads the ledger for the dry-run line, puts the CPU back to 100m/500m and rejects its own leftover approvals.

**Audience sees:** Fusion records `human_patch`, `dry_run=true`, an `approval_requested` entry. After the approval the Executor ledger shows `request_accepted`, `plan` (the two CPU fields), `metrics_before`, `blocked` and the line `DRY RUN: would have PATCH prod/victim-app (patch_deployment)` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/32_part3_variant_ledger.json`). The Deployment is back at 100m/500m afterwards.

**Say:** In test mode the whole chain runs, sense, score, decide, record, but the Executor stops at the gate and writes "would have patched". I will show you the Deployment is untouched. Switching to enforce is a deliberate, logged act and we will only do it in announced windows.

**Honest caveat:** Fusion chose a human decision, not an automatic patch, so the Executor entries exist only because we approved (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md` caveat 2). Reason: every idle workload carries a standing Security risk of 0.45, above the 0.4 ceiling for a health-only automatic patch, so the demo uses the human approval path (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` findings 17 and 27). The 2026-11-19 PASS ran before the prod baseline image was promoted. At that time the plan listed image fields as drifted (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md` caveat 1). The old `demo\scripts\demo.ps1 -Action drift` script reverts the CPU before the Executor plans, which ends in `escalated:no_drift_at_fields` (seen on 2026-11-20, `docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/23_part3_ledger.json`); that is why `demo.ps1 -Part 3` holds the drift until the approval is handled. Either way nothing is written. Also each restart writes a "not available -> test" mode_change entry (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 7).

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/RESULT.md`, `24_ledger_after_approval.jsonl`, `31_before_after.diff`, `32_no_kubeheal_writes_checks.txt`. Unit evidence only (not live): `tests/test_killswitch.py` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/02-killswitch/12_killswitch_tests.txt`).

---

## Part 4. The brain: the D-5 replay (1.5 min)

**Status:** LIVE-OK, dry run 2026-11-20 (11 s; `docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/RESULT.md`) and `demo.ps1 -Part 4` run PASS. Earlier PASS 2026-11-19, `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md`.

**Do:** `.\docs\kubeheal\demo\demo.ps1 -Part 4`. It runs the committed D-5 replay runner (the runner rolls all three Security Agent pods, so there is a short sensing gap, FINDINGS 12) and remembers the scored Security event for part 5. Optionally open the new incident page at `http://localhost:8500/incidents/<incident_id printed by the runner>`. The runner requires mode `test` and `FALCO_MODE=auto` ([D5_REPLAY.md](../D5_REPLAY.md)).

**Audience sees:** Two printed records and a cleanup line (`docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/30_runner_output.txt`). Security event: `syscall_source=replay`, `deployment=victim-app`, `owner_resolved=true`, `model_scored=true`, `sec_label=ransomware`, `sec_prediction_set=["ransomware"]`, `sec_risk=0.95`, model `security-5.0.0-c6fa12d8`. Fusion action: `auto_contain`, `dry_run=true`, `outcome=queued_for_executor`. Final line "Cleanup verified: FALCO_MODE=auto, replay mount removed, kill switch remains test". In the ledger: `DRY RUN: would have CONTAIN prod/victim-app-<pod> (request_freeze, forensic_snapshot, create_quarantine_policy, label_pod)` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md`). Run takes about 30 seconds (runner window 14:48:19Z to 14:48:49Z, same file).

**Say:** This is a recorded attack trace, not a live attack. The real Security Agent turns it into features, the real model scores it as ransomware, Fusion decides to contain, and the Executor says what it would have done. Nothing is changed because we are in test mode.

**Honest caveat:** The trace is a hand-written fixture, not a Falco capture; times and process id are synthetic, which is why the causal chain shows an attack onset on 2026-11-10 and an odd "T+" gap ([D5_REPLAY.md](../D5_REPLAY.md), `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/30_runner_output.txt`). Replay events are forced to dry run by design. Fusion's `confidence` of 1.14 is an adjusted score from the policy, not a probability (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 11). Sense is replayed because Falco is absent from this cluster. The runner restarts all three Security Agent pods, so there is a short sensing gap on every node (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 12). A "would have" entry is not a performed containment.

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md`, `30_runner_output.txt`, `40_ledger.jsonl`, `54_after_checks.txt`; older rerun `docs/kubeheal/demo-evidence/F3/10_d5_rerun.txt`. Offline fallback is `python -m pytest tests/test_d5_replay_runner.py -q`, but do not present unit output as a Security event ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F2).

---

## Part 5. The guards: full containment (2.0 min)

**Status:** LIVE-OK. Dry run 2026-11-20 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/RESULT.md`, window 40 s) and the full step 9 run on 2026-11-19 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/09-containment/RESULT.md`, PASS). `demo.ps1 -Part 5` itself has not been run live (it wraps the same `docs/kubeheal/demo-evidence/F3/f3_window.py` commands that were), so rehearse it once.

**Do:** run part 4 first (part 5 needs its scored event), then `.\docs\kubeheal\demo\demo.ps1 -Part 5`. Say the enforce-window sentence when it prints `ENFORCE WINDOW`. No click is needed: Fusion decides automatically inside the window. It creates a scratch workload `f3-demo-<time>` in `staging`, prints the rehearsal ("DRY RUN: would have CONTAIN ..."), arms the dead-man, runs the window, prints the result, the ledger size, the entropy check and the files on the restored volume. A SnapshotFreeze stays held afterwards: part 7 can release it in its window (one optional click, exercised live on 2026-11-19 and 2026-11-20), and `reset_demo.ps1` refuses to run until it is released.

**Audience sees (dry run 2026-11-20, same chain as 2026-11-19 and 2026-11-13):** the rehearsal prints "DRY RUN: would have CONTAIN staging/<pod> (request_freeze, forensic_snapshot, create_quarantine_policy, label_pod)". The window prints the mode switch seen in the Executor, both Fusion pods and the Security Agent, then `auto_contain dry_run=false`, `executed_contain ... contained`, `restore_requested`, `executed_restore ... restored`. The ledger has 42 entries in the order freeze, forensic snapshot, quarantine policy, pod label, `contained`, scale to zero, restore PVC from the pre-attack snapshot, image pinned, scale back, entropy check (5 files, 0 high entropy, clean), quarantine lifted, `restored`. The restored volume lists only clean_1.txt to clean_5.txt. Enforce window 40 s (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/55_window.txt`).

**Say:** Now the real thing, in an announced enforce window with a second, independent switch ready to force test mode. A scripted alert goes in, and from there everything is real: Fusion decides, the Executor freezes the pod through a signed request, takes a forensic snapshot, quarantines it, restores the volume from a snapshot taken before the attack and checks it is clean. Then mode goes back to test.

**Honest caveat:** The alert is scripted, because Falco is absent; the model fields are copied from the real D-5 event, so Sense is not exercised (`docs/kubeheal/DEMO_RUNBOOK.md` F3 "What is real and what is scripted"). The scratch workload lives in `staging`, because the dev tier multiplier cannot reach the automatic threshold (same section). The standing 0.45 Security risk does not matter here because the scripted event carries its own risk of 0.95, but it is the reason a normal idle workload never auto-patches (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 27). Before the restore the run writes 8 high-entropy files of random bytes plus a ransom note into the live volume (the simulated attack); the restore is from the snapshot taken before that, into a new volume, and the original volume is kept as evidence (`docs/kubeheal/demo-evidence/live-test-2026-11-19/09-containment/RESULT.md`). Real automatic containments are rate-limited per namespace by a circuit breaker; a fourth in an hour is escalated to a human instead ([DEMO_RUNBOOK.md](../DEMO_RUNBOOK.md) F3 preflight step 0, `docs/kubeheal/demo-evidence/F3/88_hmac_requests_and_breaker.txt`). k3d only, one run is not a performance claim, and the drift path after a restore (re-baselining) was not checked.

**Fallback:** `docs/kubeheal/demo-evidence/F3/README.md`, `docs/kubeheal/demo-evidence/F3/80_enforce_window_attempt3.txt`, `docs/kubeheal/demo-evidence/F3/81_attempt3_ledger.jsonl`, `docs/kubeheal/demo-evidence/F3/86_state_diff_attempt3.txt`, and the demo-image pair `docs/kubeheal/demo-evidence/F3/98_demo_image_victim_enforce_window_2026-11-13.txt` and `docs/kubeheal/demo-evidence/F3/99_demo_image_victim_ledger_2026-11-13.jsonl`.

---

## Part 6. The guardrails: HMAC, tampered and stale requests, invalid requests, M2 to human (2.0 min)

**Status:** LIVE-OK, dry run 2026-11-20 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/RESULT.md`) and `demo.ps1 -Part 6` run PASS in 11 s. One fix was needed: the M2 runner crashed with a NameError (my earlier edit), fixed and covered by a regression test (commit `e11b7c8`). Earlier PASS 2026-11-19: `docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/RESULT.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT.md` and `RESULT_stale_and_uid.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`.

**Do:** `.\docs\kubeheal\demo\demo.ps1 -Part 6`. It runs, in this order: the HMAC smoke (signed accepted as a dry run, unsigned and tampered refused), the four invalid-request cases, the stale and wrong-pod-id cases, and the M2 case (two labels go to a human, the same event with one label would auto-patch), prints one plain line per check, then rejects the scripted M2 approval it created. No click needed. The signed freeze request is real, so the kill switch must be `test` (the script checks).

**Audience sees:** HMAC smoke prints three lines: signed `status=dry_run reason=mode_test: nothing was written`, unsigned `status=refused reason=invalid_hmac`, tampered `status=refused reason=invalid_hmac`, then "Cleanup verified" (`docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/30_smoke_output.txt`). Invalid requests: bad namespace, unknown action `wipe`, missing pod UID, protected namespace, stale (`expired`) and mismatched pod UID (`pod_uid_mismatch`) are each refused with `frozen=0` and a valid response signature (`docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT_stale_and_uid.md`). M2: the runner output shows a human decision `human_patch` whose rationale reads "prediction set is not exactly one label (health_set=['degraded', 'benign'], ...) ... Human approval required", while the twin with a one-label set gives `auto_patch` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/62_attempt2_ledger_inc-20261119-151729-3958c737.jsonl`).

**Say:** Every containment request is signed with a key that is separate from the Redis password. An unsigned or modified request is refused, and so is an old request replayed later, or one naming the wrong pod. The last check shows the model can be unsure: when its prediction set has two labels, the policy refuses to act automatically and asks a human.

**Honest caveat:** All inputs are scripted and labelled `scripted: true`; this proves the guardrails, not model quality (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`). The calm Security response in the M2 case is scripted; with live state victim-app cannot auto-patch from the score path at all, because of the standing 0.45 risk (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md` caveat 1, `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 17). The first M2 attempts missed the gate for exactly that reason and are disclosed in the same RESULT.md. Refusals are proven by signed results and agent logs, not by ledger entries (`docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/RESULT.md`). The smoke is in `test` mode, so no applied freeze is shown here; the applied freeze is part 5.

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/04-hmac/30_smoke_output.txt` and `51_after_checks.txt`; `docs/kubeheal/demo-evidence/live-test-2026-11-19/05-invalid-requests/30_runner_output.txt` and `80_ext_runner_output.txt`; `docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`, `61_m2_attempt2_output.json`, `30_runner_output.json`.

---

## Part 7. Drift fix with approval, plus the p99 rollback (2.0 min)

**Status:** LIVE-OK for the heal, FALLBACK for the p99 rollback. Dry run 2026-11-20 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/RESULT.md`): the owner approved in an enforce window and the Executor ended `patched_kept` after three canary windows. The scripted p99 rollback (`F10/scripted_canary_run.py`) did NOT repeat its 2026-11-13 result on 2026-11-20 (heal case rolled back for a missing metric, then the script stopped), so the owner decided: the p99 rollback is shown from the saved 2026-11-13 evidence only, no code change, no live retry (FINDINGS 34). `demo.ps1 -Part 7` itself has not been run live (it wraps the same steps), so rehearse it once.

**Do:** `.\docs\kubeheal\demo\demo.ps1 -Part 7`. It holds a CPU drift on `prod/victim-app` (50m), starts traffic first and checks that the "before" reading is real (`docs/kubeheal/demo/check_before_reading.py`: throttle above 1 percent and a p99 series), waits for Fusion's approval request, arms the dead-man, opens the enforce window and prints `CLICK NOW:`. **PRESENTER OR EXAMINER CLICK:** on `http://localhost:8500/approvals` open the incident it names, paste the admin token off screen and click Approve (within about 3 minutes). If a snapshot freeze from part 5 is held it also names that incident page: optionally type a reason of at least 10 characters and click Release snapshot freeze. Press Enter. The window closes by itself when the Executor finishes (about 3 minutes); the script then reverts the drift if the heal was not kept, stops its traffic, rejects its leftover approvals and ends with `PART 7: PASS` (kept) or `PART 7: use fallback: ...`. The p99 rollback is shown from the recorded run, not live: open `docs/kubeheal/demo-evidence/F10/README.md`.

**Audience sees (live, dry run 2026-11-20):** Executor ledger `plan` (the two CPU fields), `metrics_before`, `patched`, three `canary_window` entries, `kept`, `result patched_kept` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/80_part7_ledger.json`); in that run p99 went from 988.9 ms before to 494, 550 and 705 ms in the three windows. **Recorded p99 rollback (2026-11-13, not live):** prod scratch p99 495.21 ms before and 4,407.69 ms in window 1, result `rolled_back:window 1: http_p99_latency_ms worse: 4407.688293090404 > 495.2149812739342`, prior CPU 100m/500m read back (`docs/kubeheal/demo-evidence/F10/README.md`).

**Two outcomes, one short line each (pick the one on screen):**
- **If `patched_kept`:** "The Executor patched one field, watched three windows, saw the p99 improve, and kept the change. If the p99 had got worse it rolls back by itself, and here is the recorded run where it did."
- **If rolled back for a missing metric (`... missing after patch`):** "It rolled back because it could not read a metric, and that is the design: the canary refuses to keep a change it cannot verify. A safe failure, not a bad fix; we logged it as finding 34. Here is the recorded run where a bad p99 was rolled back."

**Say:** When a configuration drifts, KubeHeal does not just undo it. It proposes the smallest patch, a human approves it, the Executor patches one field and then watches latency and CPU throttling. If latency gets worse, it rolls the change back by itself and tells a human.

**Honest caveat:** The p99 rollback evidence uses scripted, PVC-free scratch Deployments and scripted requests through the Executor stream; Prometheus supplied the real p99 and throttle samples (`docs/kubeheal/demo-evidence/F10/README.md`). It is not victim-app, and the live scripted re-run on 2026-11-20 did not repeat it (FINDINGS 34), so it is shown from the saved 2026-11-13 files. Also: the Executor's "before" reading can be missing or exactly zero, because cAdvisor throttle samples arrive sparsely (`docs/kubeheal/demo-evidence/live-test-2026-11-19/12-dry-run/INVESTIGATION_34.md`); in the 2026-11-20 heal the throttle reading was missing before the patch, so the keep decision rested on p99 alone, and on 2026-11-19 a zero before reading caused a rollback (FINDINGS 28). Automatic patching cannot fire for any idle workload because every one holds a Security risk of 0.45 above the 0.4 ceiling, so the demo uses the human approval path (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` findings 17 and 27). Baselines for dev and prod victim-app were promoted by a scripted trigger with a real owner approval; the live Health Agent would never have proposed them (`docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md` caveat 1). Executor patches also reset `maxUnavailable` (`docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md` caveat 5). Dry-run versus enforce: the earlier drift walkthrough was dry run only (`docs/kubeheal/demo-evidence/F10/F10_drift_walkthrough_2026-11-13.md`).

**Fallback:** `docs/kubeheal/demo-evidence/F10/README.md`, `docs/kubeheal/demo-evidence/F10/F10_scripted_run_30de436bd53a4ceebb89b2586414bb18.txt`, `docs/kubeheal/demo-evidence/F10/F10_canary_ledger_metrics.json`, `docs/kubeheal/demo-evidence/F10/deadman_30de436bd53a4ceebb89b2586414bb18.txt`; for the baseline `docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md`.

---

## Part 8. HPA load test (2.0 min)

**Status:** LIVE-OK, run once 2026-11-20 (`docs/kubeheal/demo-evidence/live-test-2026-11-19/13-hpa-load/RESULT.md`): 99,874 of 99,874 checks, 0 failed, HPA 2 to 8 to 2, about 7 minutes in total. `demo.ps1 -Part 8` wraps the same `demo/scripts/hpa_load.ps1` command and has been tested in its fallback and refusal paths only, so rehearse it once.

**Do:** `.\docs\kubeheal\demo\demo.ps1 -Part 8` (needs mode `test`, so run it after any enforce window has closed). It starts the 90-second load and prints the HPA lines as they arrive; narrate the load stage, move on to part 9, and show the scale-down from the live lines or the evidence when it arrives (the run took about 7 minutes on 2026-11-20 and 12 min 29 s on 2026-11-13, so it cannot finish inside the 2-minute slot). In Grafana `http://localhost:3000` (log in yourself, off screen) open "KubeHeal Overview" and show "Available KubeHeal replicas" and "Model requests in flight". No click needed.

**Audience sees (2026-11-20 run, `docs/kubeheal/demo-evidence/live-test-2026-11-19/13-hpa-load/10_hpa_load_output.txt`):** 32 virtual users for 90 seconds, 99,874/99,874 checks passed (includes 5 warm-up requests), 0 failed requests, median 24.89 ms, p95 56.92 ms, about 1,042 requests/s, HPA desired 2, 4, 7, 8 within about 40 seconds of the start and back to 2 about 5 minutes after the load; Grafana panel screenshot `docs/kubeheal/demo-evidence/live-test-2026-11-19/13-hpa-load/31_grafana_available_replicas.png`. The 2026-11-13 clean run for comparison: 113,873/113,873 checks, p95 37.9 ms (`docs/kubeheal/demo-evidence/F11/README.md`).

**Say:** The scoring services scale on request queue depth. We hit them with synthetic load and the autoscaler adds replicas, then removes them when the load stops. This tests the scoring tier only, not the full incident pipeline.

**Honest caveat:** One clean run is not a performance guarantee. Five warm-up requests are included in the counts, and two earlier runs had 12 first-second connection refusals that are retained as failed evidence, with a cause that is not proven (`docs/kubeheal/demo-evidence/F11/README.md`). The Grafana panel "Queue depth and stream lag" never shows data (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` finding 6), so use the replicas panel and the script's HPA lines instead. The load is synthetic scoring traffic; the HPA test says nothing about incident-handling latency (`docs/kubeheal/DEMO_RUNBOOK.md` F11).

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/13-hpa-load/RESULT.md` and `31_grafana_available_replicas.png`, `docs/kubeheal/demo-evidence/F11/hpa-run-2026-11-13-clean-warmup.txt`, `F11/grafana-f11-2026-11-13.png`, `F11/README.md`; P11 run in `docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md`.

---

## Part 9. Honest wrap-up (1.0 min)

**Status:** TALK ONLY, no live step.

**Do:** Open `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` and scroll the findings table; keep `docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md` ready for the "not measured" table.

**Audience sees:** A findings list that records what did not work as hoped, each with an evidence path and status (`docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md`).

**Say:** What is proven: the guard rails, the kill switch, the signed containment channel and a replayed attack through to a dry-run decision. What is not: detection of a real attack, because Falco is absent and our attack data is partly synthetic, and no action latency or recovery numbers beyond a few runs. Our own tests found design gaps, for example an idle workload always scores 0.45 Security risk, so a human approves every patch, and we have listed them rather than hide them.

**Honest caveat:** Replayed trace and scripted alert (Falco absent); the standing 0.45 Security risk of every idle workload means automatic patching cannot fire and the demo uses the human approval path (`docs/kubeheal/demo-evidence/live-test-2026-11-19/08-security-045/REPORT.md`); scripted triggers for baseline and policy cases (`docs/kubeheal/demo-evidence/live-test-2026-11-19/06-policy-gates/RESULT.md`, `docs/kubeheal/demo-evidence/live-test-2026-11-19/07-baseline/RESULT.md`); dry run versus enforce was shown only in announced windows. Not measured: RPO/RTO, per-stage timing, comparison baselines, FP32 versus FP16, and the scenario matrix (`docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md`).

**Fallback:** `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` and `docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md`.
