# Step 8: Drift heal on the human path (owner click), 2026-11-19

Target: the real `prod/victim-app`. Drift held by me (CPU request and limit 50m, golden 100m/500m, current image `b20261113071011` so no image rollback is involved). The decision chain is real: Health Agent, Fusion, dashboard approval by the owner, Executor canary patch. Nothing in this step is a scripted decision; only the drift injection and the traffic are mine.

## Timeline (UTC, `00_times.txt`)
| Time | Event |
|---|---|
| 16:23:38 | drift injected (`kubectl patch`), mode `test`, lock held |
| 16:24:21 to 16:28:28 | Fusion raised 4 pending `human_patch` approvals for the held drift (FINDINGS 13 again); I rejected the 3 older ones (`30_reject_duplicates.txt`) and kept `inc-20261119-162828-9ea56bc6` |
| 16:40:42 | dead-man armed, 420 s |
| 16:41:06 | enforce window opened through the dashboard API (ledger `mode-a72ade3c000b42aaa3054e785635d184`); traffic generator and watcher started before |
| 16:43:34 | **owner pressed Approve** (ledger `approved`, `approved_by admin:dashboard-admin`, `dry_run false`, `mode enforce`); Executor accepted, planned, saved a rollback point and patched |
| 16:44:10 | canary window 1 judged not improved |
| 16:44:36 | Executor rolled back; result `rolled_back:window 1: cpu_throttle_percent worse: 43.220338983050844 > 0.0` |
| 16:44:37 | watcher set mode back to `test` (ledger `mode-d413547fe5464272bc86b095190930dc`), dead-man END at 16:44:38 `ended_by=mode_returned_to_test` |
Enforce window: 16:41:06Z to 16:44:37Z (3 min 31 s). Mode read back as `test` afterwards.

## What the ledger shows (`50_ledger.jsonl`, incident `inc-20261119-162828-9ea56bc6`)
`approval_requested` (16:28:28), `approved` and `request_accepted` (16:43:34, same instant), `plan` (drifted fields: `resources.limits.cpu` and `resources.requests.cpu`; no image field), `metrics_before` (`cpu_throttle_percent 0.0`, `http_p99_latency_ms 540.0`), `rollback_point_saved`, `intent_patch_deployment`, `patched`, `canary_window` 1 (`improved false`: `cpu_throttle_percent 43.22`, `http_p99_latency_ms 450.65`), `intent_rollback_deployment`, `rolled_back`, `result`, `executor_escalation`, `executor_result`.
The Executor's write is visible on the Deployment: a new field manager `OpenAPI-Generator` (the Executor's Kubernetes client) appeared next to `k3s`, `kubectl-client-side-apply` and `kubectl-patch` (`60_after_revert.json`).

## Result
| Check | Expected | Observed | Result |
|---|---|---|---|
| Human path end to end | drift raises an approval, owner approves in the UI, Executor patches with a canary | yes, every link recorded in the ledger (above) | PASS |
| Plan is only the drift | CPU fields only, no image rollback | `drifted` lists only the two CPU fields | PASS |
| Heal kept after the canary | `patched_kept` | **not met**: rolled back in window 1 | FAIL for the "kept" outcome |
| Safety of the window | mode `test` after, dead-man observed it | yes (above) | PASS |
| Cleanup | spec restored | the rollback itself restored the pre-patch (drifted) spec as designed; I then reverted my drift by hand at 16:45:47Z; template identical to the before snapshot (`60_after_revert.json`) | PASS |

**Verdict: PARTIAL.** The human path works end to end and the canary safety net works, but on this real workload the heal did NOT survive the canary, and the p99 rollback was not demonstrated (p99 actually improved, 540.0 to 450.65 ms).

## Why it rolled back (read from `agents/executor/drift.py` `improved`)
The rule is: in every canary window no metric that was present before may be worse, and at least one must be strictly lower. The throttle reading before the patch was exactly 0.0, so any throttling afterwards counts as worse, even though p99 improved. The throttling after the patch (43.2%) is most likely the replacement pod's start-up plus the traffic burst; I did not isolate that. In the accepted run of 2026-11-13 (F10) the before throttle was 100%, so no later reading could be worse and the heal was kept. See FINDINGS 28.

## Side effects, all explained
- The Executor's rolling-snapshot scheduler writes real snapshots as soon as the mode is `enforce`: `kubeheal-roll-victim-data-1795106574` (prod, KubeHeal's own rotation, kept) and one of my staging scratch PVC (`snapshot-749fb883...` ledger, removed with the scratch objects in step 13). See FINDINGS 29.
- 4 duplicate approvals from the held drift and one more raised at 16:44:13 (`inc-20261119-164413-fb94a74f`) were rejected with notes; pending is the owner's dev dry-run item only (`71_reject_extra.json`).
- The rollback ended with an `executor_escalation` (an open human item for this incident); to be resolved with a ledger entry in step 13.

## What this means for the demo
Part 7 cannot promise "kept" on the real victim-app unless the before window is already under heavy CPU load. The 2026-11-13 scripted F10 run (`F10/scripted_canary_run.py`, kept and p99 rollback, both on scratch Deployments) remains the dependable demonstration; the human-path click on the real workload is honest but may end in a rollback. A retry with a saturated before window is planned in the part C dry run.
