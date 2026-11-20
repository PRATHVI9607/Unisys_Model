# Step 9: Ransomware full containment, 2026-11-19

Scratch Deployment `staging/f3-live-0a` (PVC-backed, run label `kubeheal.io/f3-run=f3-live-0a`), runner `F3/f3_window.py` (prep, rehearse, window). Cluster lock held for the work and released afterwards; independent dead-man armed for the window.

## The question asked: are high-entropy files written to the pod volume before the restore?
**Yes.** The run is a simulated attack followed by a real recovery, not only a snapshot restore:
1. `prep` (test mode) writes 5 clean files (clean_1.txt to clean_5.txt) into the scratch PVC and takes the rolling snapshot `kubeheal-roll-f3-live-0a-data-1795105166` at 16:19:26Z. This is the pre-T0 snapshot.
2. At T0 (16:20:06Z, inside the enforce window) the script writes **8 high-entropy files, 32768 bytes each from `/dev/urandom` (`doc_1.locked` to `doc_8.locked`), plus a ransom note (README_RANSOM.txt)** into `/data` of the running pod (listing in `40_enforce_window.txt`). It then publishes the scripted alert.
3. The Executor's restore creates a NEW PVC from the pre-T0 rolling snapshot (`f3-live-0a-data-restore-inc-20261119-162006-81f2c496`), repoints the Deployment to it and pins the image. The restored volume holds only the 5 clean files (`60_state_after_window.txt`). The original PVC (which received the encrypted files) is kept, together with a forensic snapshot taken after T0 (`kubeheal-forensic-f3-live-0a-data-inc-20261119-162006-81f2c496`).
So the pod volume really does receive high-entropy files before the restore, and the recovery is from the snapshot taken before T0. The attack itself is simulated by the script (random bytes, not real ransomware).

## Timeline (UTC, `00_times.txt`)
| Time | Event |
|---|---|
| 16:19:18 | step start, lock held, mode test |
| 16:19:29 | `prep` done, pre-T0 snapshot ready (`10_prep.txt`) |
| 16:19:36 | `rehearse` in test mode: `auto_contain` `dry_run=true`, `executed_contain` = `DRY RUN: would have CONTAIN staging/f3-live-0a-569df998f5-85k2x (request_freeze, forensic_snapshot, create_quarantine_policy, label_pod)`, incident `inc-20261119-161937-2ccc3073` (`20_rehearse_test_mode.txt`) |
| 16:19:48 | dead-man armed, 300 s |
| 16:20:01 | enforce window opens; mode switch seen in the Executor, both Fusion pods and the Security Agent on the scratch pod's node before any write |
| 16:20:06 | T0, attack files written, scripted alert published (`sec-f3-1795105206886-f3-live-0a`) |
| 16:20:07 | `auto_contain` `dry_run=false`, incident `inc-20261119-162006-81f2c496` |
| 16:20:11 | `executed_contain` = `contained`, then `restore_requested` |
| 16:20:33 | `executed_restore` = `restored` |
| 16:20:38 | mode back to `test` (read back); dead-man END `ended_by=mode_returned_to_test` at 16:20:39 |
Enforce window: 16:20:01Z to 16:20:38Z (37 s).

## Result
| Check | Expected | Observed | Result |
|---|---|---|---|
| Ledger order | freeze, forensic snapshot, quarantine, label, contained, restore (scale to 0, restored PVC, repoint, scale back), entropy check, lift quarantine, `restored` | 42 ledger entries in exactly that order (`50_ledger_window.jsonl`): `freeze_confirmed` (`mode_seen: enforce`, cgroup `kubepods/burstable/pod140ed96e-...`), `rolling_snapshots_frozen`, `forensic_snapshot_created`, `quarantine_policy_created`, `pod_labelled`, `result: contained`, `restore_requested`, `scaled_to_zero`, `restored_pvc_created` from the pre-T0 snapshot, `repointed_and_pinned`, `scaled_back`, `entropy_checked`, `quarantine_labels_removed`, `quarantine_lifted`, `result: restored` | PASS |
| Entropy rescan | restored volume clean | `entropy_checked`: `clean: true`, 5 files scanned, 0 high-entropy, 0 unreadable, verdict `clean` | PASS |
| Restored volume | only the clean files | `/data` of the restored pod lists only clean_1.txt to clean_5.txt; no `.locked` file and no ransom note | PASS |
| Quarantine | lifted | no quarantine label on the restored pod; no NetworkPolicy left in staging | PASS |
| Kill switch | test before and after, no write in test | rehearsal wrote nothing (dry run); mode `test` before and after the window (read back), dead-man observed it | PASS |
| Consistency with 2026-11-13 evidence | same chain | same 42-entry chain and order as `F3/81_attempt3_ledger.jsonl` and `F3/99_demo_image_victim_ledger_2026-11-13.jsonl` (counts as stated in `docs/kubeheal/DEMO_RUNBOOK.md`); no contradiction | PASS |

**Verdict: PASS.**

## Caveats
1. **The alert is scripted** (Falco is absent). The Sense stage is not exercised; everything from Fusion onward is real (decision, stream, Executor validation, HMAC-signed freeze request and answer, every Kubernetes write through the kill-switch gate, Jobs, PVCs, snapshots, ledger).
2. **Source event replaced:** the runner copies the model fields from a real, model-scored D-5 event. The 2026-11-12 default event has expired from Redis (22 h TTL), so the run used today's D-5 event `sec-20261119-144835-233742-victim-app-794c946c47-9mmcs` through the new `F3_SOURCE_EVENT` override (default unchanged). Identity, timestamps and T0 are the scratch pod's.
3. The attack is simulated (random bytes written by the script).
4. Left in place on purpose for step 10: the scratch Deployment and both PVCs, both snapshots, and the held SnapshotFreeze key `kubeheal:snapfreeze:staging:f3-live-0a-data` (the incident is closed but the freeze was not released). Containment breaker for staging: 1 of 3 per hour (TTL about 3600 s).
5. As in the runbook, the golden baseline of the scratch workload was not re-baselined after the restore.
