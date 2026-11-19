# Step 3: D-5 replay, 2026-11-19

Window: `00_times.txt` (14:48:18Z to 14:49:15Z; runner 14:48:19Z to 14:48:49Z). Mode `test` throughout, no enforce window, no dead-man. Runner: `scripts/d5_replay_runner.py --timeout-s 120`, exit 0.

| Check | Expected | Observed | Result |
|---|---|---|---|
| Security event | `syscall_source=replay`, `deployment=victim-app`, `owner_resolved=true`, single `ransomware` label | `syscall_source=replay`, `deployment=victim-app` (prod), `owner_resolved=true`, `model_scored=true`, `sec_label=ransomware`, `sec_prediction_set=["ransomware"]`, `sec_risk=0.95`, `sec_uncertain=false`, model `security-5.0.0-c6fa12d8` (`30_`) | PASS |
| Fusion action | targets the Deployment, `dry_run=true` | `auto_contain` on prod/victim-app (pod `victim-app-794c946c47-9mmcs`), `dry_run=true`, outcome `queued_for_executor`, incident `inc-20261119-144835-5f636b68` | PASS |
| Executor entries | would-have entries, no workload action | ledger 7 entries (`40_`): `request_accepted` (`dry_run_requested=true`), `blocked request_freeze`, `result` and `executor_result` = `DRY RUN: would have CONTAIN prod/victim-app-794c946c47-9mmcs (request_freeze, forensic_snapshot, create_quarantine_policy, label_pod)`. No write-type step. Executor log: start-up lines only. | PASS |
| Cleanup | replay mount removed, `FALCO_MODE=auto`, mode `test` | runner line "Cleanup verified"; my check: no replay volume, mount or env left in the DaemonSet, `FALCO_MODE=auto`, mode `test`, ConfigMaps identical to before (`54_`) | PASS |
| Cluster state | victim-app unchanged | `prod/victim-app` snapshot IDENTICAL before and after; prod NetworkPolicies 0; no quarantine label; VolumeSnapshots 4 before and after | PASS |
| `security-agent` DaemonSet | restored | spec identical, only `generation` 25 to 27 (patch and restore) | PASS |
| Grafana | panels now show data (FINDINGS 6) | counters exist: `kubeheal_decisions_total{auto_contain}=1`, `kubeheal_dry_run_actions_total{contain}=1`; decision and action panels now have series (`60_`). Queue depth and stream lag still has no series. | PASS (finding 6 stands) |

**Verdict: PASS.**

Limits: the trace is a hand-written synthetic fixture adapted to the live pod, so this proves Security Agent scoring, Fusion decision and Executor dry-run intake, not live Falco capture and not enforce containment. A "would have" entry is not a performed containment. The runner rolled all 3 Security Agent pods (FINDINGS 12). Side effects: ledger and Redis entries for this incident only; no approval to give.
