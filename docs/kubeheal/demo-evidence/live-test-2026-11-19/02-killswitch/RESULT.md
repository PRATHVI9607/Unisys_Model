# Step 2: Kill switch in test mode, 2026-11-19

Window: `00_times.txt` (14:25:53Z to 14:28:53Z, about 3 minutes). Mode `test` the whole time; no enforce window, no dead-man needed. Mode read back as `test` at the end.

| Check | Expected | Observed | Result |
|---|---|---|---|
| Mode from 4 places | all `test` | ConfigMap `test`; dashboard API `test`, readable, dry_run true; both Fusion replicas and the Executor log `mode None -> test (configmap)` (`10_`) | PASS |
| `POST {"mode":"test"}` | `unchanged`, no write | `{"status":"unchanged","changed":false}`; no ledger object written in that window (`13_`). The history table is capped at 50 rows, so row count was not used as evidence. | PASS |
| Kill-switch tests | pass | 34 passed, 1 skipped (`12_`). The earlier "24" was my miscount of test functions; parametrized cases make 34. The skipped test flips the live cluster mode and needs `KUBEHEAL_LIVE_KILLSWITCH_TEST=1`; it was not run. | PASS |
| Live incident in test mode | Fusion decides, ledger has dry-run entries | Drift CPU 50m/50m on `prod/victim-app` (`21_`). Incident `inc-20261119-142706-1421079d`: decision `human_patch`, `dry_run=true`, `approval_requested` pending (`22_`). After a dashboard approval in test mode (`dry_run_approved`, `23_`): Executor `request_accepted` (`dry_run_requested=true`), `plan`, `blocked patch_deployment`, `result` and `executor_result` = `DRY RUN: would have PATCH prod/victim-app (patch_deployment)` (`24_`). | PASS |
| Before/after diff | only the drift I injected; zero KubeHeal changes | After the revert the Deployment template, replicas, strategy, NetworkPolicies (0), Services, PVC and field managers are identical (`31_before_after.diff`). Differences: generation 17 to 19 and revision 16 to 18 (exactly my 2 kubectl patches), a replaced pod (new name, restarts 1 to 0), ReplicaSet revisions renumbered. Executor log has no write line, ledger has no `patched`, `intent_*`, `rolled_back` or quarantine step, VolumeSnapshots still 4 (`32_`). | PASS |
| Revert | spec matches original | CPU 100m/500m, template equal to the before snapshot | PASS |

**Verdict: PASS.**

Caveats (read before relying on this):
1. The Executor's "would have PATCH" plan lists image fields as drifted, not CPU. The CPU drift was already reverted when the Executor ran (the script restores it right after Fusion's action), and the plan is built against live state. The patch it would have made is an image rollback to the old baseline image (FINDINGS 8). The decision itself was triggered by the injected CPU drift (top factor `cpu_throttle_mean`).
2. Fusion chose `human_patch` (human approval), not an automatic PATCH, so the Executor entries exist only because I approved in test mode.
3. Side effects of this step, all ledger or Redis only: one dry-run rolling-snapshot ledger entry (`snapshot-11c4...`, a 5-minute timer, no snapshot created), a second incident `inc-20261119-142823-c34f2b56` (`observe`, no action), and my incident closed by a `rejected` entry (`26_`, `27_`). Pending approvals: 0.
