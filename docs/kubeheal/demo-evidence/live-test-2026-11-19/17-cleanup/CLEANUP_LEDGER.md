# Cleanup ledger, 2026-11-20 (owner approval "ok, apply reset_demo.ps1", forensic snapshots kept)

Everything removed here was created on 2026-11-19 or 2026-11-20 by this live test. Cluster `k3d-kubeheal` only, mode `test` before and after, no snapshot freeze held (checked before the apply). Plan shown first: `10_reset_plan_dry_run.txt`. Raw output: `21_reset_apply_output.txt`, `22_snapshot_cleanup.txt`. Applied 02:56:38Z (08:26 IST).

## Applied with `docs/kubeheal/demo/reset_demo.ps1 -Apply` (17 actions, all DONE)
| # | Kind | Object |
|---|---|---|
| 1 | Deployment | dev/f10-scripted-dev-7dcb717d |
| 2 | Deployment | prod/f10-scripted-prod-7dcb717d |
| 3 | Deployment | staging/f3-dry-1 |
| 4 | Deployment | staging/f3-live-0a |
| 5 | Service | dev/f10-scripted-dev-7dcb717d |
| 6 | Service | prod/f10-scripted-prod-7dcb717d |
| 7 | PVC | staging/f3-dry-1-data |
| 8 | PVC | staging/f3-dry-1-data-restore-inc-20261120-015914-0602e9ed |
| 9 | PVC | staging/f3-live-0a-data |
| 10 | PVC | staging/f3-live-0a-data-restore-inc-20261119-162006-81f2c496 |
| 11 | Redis key | kubeheal:baseline:dev:f10-scripted-dev-7dcb717d |
| 12 | Redis key | kubeheal:rollback:dev:f10-scripted-dev-7dcb717d |
| 13 | Redis key | kubeheal:security:score:dev:f10-scripted-dev-7dcb717d |
| 14 | Redis key | kubeheal:baseline:prod:f10-scripted-prod-7dcb717d |
| 15 | Redis key | kubeheal:security:score:prod:f10-scripted-prod-7dcb717d |
| 16 | Redis key | kubeheal:security:score:staging:f3-live-0a |
| 17 | Redis key | kubeheal:security:score:staging:f3-dry-1 |
No snapfreeze key was deleted (the script cannot; both freezes had been released through the dashboard on 2026-11-20 with ledger entries).

## Deleted by exact name with kubectl (owner decision: rolling snapshots only)
| Kind | Object (namespace staging) |
|---|---|
| VolumeSnapshot | kubeheal-roll-f3-dry-1-data-1795139928 |
| VolumeSnapshot | kubeheal-roll-f3-live-0a-data-1795105166 |
| VolumeSnapshot | kubeheal-roll-f3-live-0a-data-restore-inc-20261119-162006-81f2c496-1795106574 |

## KEPT on purpose (owner decision: preserved evidence of the step 9 and dry-run attacks, may be shown in the demo)
| Kind | Object (namespace staging) | State after the PVC deletions |
|---|---|---|
| VolumeSnapshot | kubeheal-forensic-f3-live-0a-data-inc-20261119-162006-81f2c496 | ReadyToUse true |
| VolumeSnapshot | kubeheal-forensic-f3-dry-1-data-inc-20261120-015914-0602e9ed | ReadyToUse true |
Their source PVCs are gone, but the snapshots stayed ReadyToUse (`22_snapshot_cleanup.txt`). `reset_demo.ps1` only reports them (no scratch label), and `F3/f3_window.py cleanup` for a given run name would select snapshots by the incident label, so do not run `cleanup` for `f3-live-0a` or `f3-dry-1` if you want them kept.

## Not touched
victim-app (dev and prod) and `victim-data` with its snapshots, the baseline, veto and Fusion contexts, circuit-breaker keys, ledger data, secrets, the owner's pending dev item `inc-20261119-150321-a59739db`, the step 8 executor escalation (still open), and the escalation stream (17 entries).

## After
`preflight.ps1`: READY, 11 pass, 1 warn (the pending approval above), 0 fail (`30_preflight_after_reset.txt`). Cluster lock RELEASED.
