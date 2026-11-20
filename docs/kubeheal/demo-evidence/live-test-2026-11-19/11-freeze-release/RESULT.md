# Step 10: Dashboard snapshot-freeze release (owner click), 2026-11-19 / 2026-11-20

Target: the SnapshotFreeze held on staging scratch PVC `f3-live-0a-data` by the closed incident `inc-20261119-162006-81f2c496` (step 9). The release path had never been exercised through the UI before this step.

## Test mode first (2026-11-19 16:47Z, `10_*` to `13_*`)
| Check | Observed |
|---|---|
| Reason shorter than 10 characters | refused, HTTP 422 (`11_short_reason_refused.txt`) |
| Release in mode `test` | `status: dry_run`, `released: false` (`12_dry_run_response.json`); key still held; ledger seq 43 `snapshot_freeze_release_dry_run` (`13_dry_run_ledger.txt`) |

## Real release in an enforce window (UTC, 2026-11-20)
| Time | Event |
|---|---|
| 01:45:24 | dead-man armed, 300 s (`21_deadman.log`, run id `20_run_id.txt`) |
| 01:45:34 | enforce window opened through the dashboard API by `window_watch_key.py` (ledger `mode-714fd5100e2343bd8682948cd0a393b5`); key held with `inc-20261119-162006-81f2c496` |
| 01:47:10 | **owner clicked Release snapshot freeze** with the reason "live test step 10 release"; ledger seq 44 `snapshot_freeze_released` (`31_ledger_seq43_44.json`, actor `admin:dashboard-admin`, mode `enforce`, `forced:false`, `incident_closed:true`, pvcs staging/f3-live-0a-data); the watcher saw the key gone and closed the window |
| 01:47:10 | mode back to `test` (ledger `mode-036f168c0ea140c0a86c402f458e0969`), read back `test`; dead-man END 01:47:11 `ended_by=mode_returned_to_test` (`22_window_watch.log`) |
Enforce window: 01:45:34Z to 01:47:10Z (96 s).

## Result
| Check | Expected | Observed | Result |
|---|---|---|---|
| UI release works | owner enters a reason, clicks, freeze released | yes; the incident now reports `snapshot_freeze: {available: true, held: []}` (`30_incident_after.json`) | PASS |
| Ledger entry | `snapshot_freeze_released` with actor and reason, written before the key removal | seq 44 present with actor, reason, mode enforce. The order is guaranteed by the route (`dashboard/admin_routes.py`, `_append` before `freeze_delete_if_owned`); the ledger timestamp (01:47:10.50Z) and the watcher seeing the key gone within its 2 s poll are consistent with it. I could not read the key's deletion time directly | PASS |
| Key removed | key gone | `GET kubeheal:snapfreeze:staging:f3-live-0a-data` returns nothing | PASS |
| Nothing else deleted | PVCs and snapshots untouched | both PVCs (`f3-live-0a-data`, `f3-live-0a-data-restore-inc-...`) still Bound; all 3 VolumeSnapshots still ReadyToUse | PASS |
| Safety of the window | mode `test` after, dead-man observed it | yes | PASS |

**Verdict: PASS.**

## Notes and caveats
- The owner (not a script) pressed the button, so the actor is real. The mode in the entry is `enforce` because the release only acts in an enforce window.
- The incident was already closed, so no `force` was needed; the force path was not exercised.
- Timing: this step ran about 9 hours after the other steps (owner away overnight); the scratch objects of step 9 were left in place until now on purpose. They are removed in step 13.
- Side effect to remember: with the freeze gone, the Executor's rolling-snapshot scheduler may resume snapshotting the scratch PVC while the mode is `enforce`; the window was 96 s long and I saw no new snapshot (3 snapshots present, same as before).
