# Step 7: Baseline promotion dev and prod, 2026-11-19

Targets: the real `dev/victim-app` and `prod/victim-app`. The live Health Agent route is blocked for victim-app by its 0.45 Security risk (FINDINGS 21), so the TRIGGER and the benign assessment are scripted (`F5/scripted_victim_baseline.py`, tests `tests/test_demo_f5_victim_baseline.py`, 6). The writes are the real functions the Health Agent calls (`baseline.store_candidate`, `record_dry_run`, `promote_baseline`) against the live specs. The prod approval is the owner's own click in the dashboard.

## Timeline
| UTC | Event | Evidence |
|---|---|---|
| 15:28:42 | prod candidate `633a82a80cd22d55ca4014f3` stored (changed fields: the two image fields only) and dev dry-run ledger entry written, mode `test` | `20_candidate.json`, `20_dev-dry-run.json` |
| 15:36:47 to 15:37:15 | blockers released at the owner's request: 13 Fusion contexts closed, one veto hash removed, ledger entries first, probe then returns nothing | `30_` to `43_`, FINDINGS 22 to 25 |
| 15:38:52 | owner's Approve in TEST mode: `baseline_promotion_dry_run`, candidate stays, golden unchanged | `50_`, `51_` |
| 15:43:14 | dead-man armed, 300 s | `deadman_67176906...txt` |
| 15:43:50 | mode `enforce` through the dashboard API (ledger `mode-0653a79926c6419b92c22c90e8879b4a`, actor `admin:dashboard-admin`) | `63_` |
| 15:43:51 | dev auto promotion (scripted trigger), `status: promoted` | `64_dev_promote.json` |
| 15:46:00 | owner's Approve of the prod candidate: `baseline_promoted`, `kind=approved` | `71_ledger_baseline.prod.victim-app.jsonl` |
| 15:46:02 | watcher closed the window (`candidate_resolved`), mode `test` through the dashboard API (ledger `mode-f5e71bcf3124427dad8d437d95a7490b`); dead-man ended `mode_returned_to_test` | `62_watcher.log`, dead-man log |

Enforce window: 15:43:50Z to 15:46:02Z (2 min 12 s). Mode read back as `test` afterwards.

## Results
| Check | Expected | Observed | Result |
|---|---|---|---|
| Test-mode approve (7a) | dry run, baseline unchanged, candidate stays | ledger seq 4 `baseline_promotion_dry_run` (approver `admin:dashboard-admin`, `mode=test`, `applied=false`); both golden digests unchanged; candidate pending | PASS |
| Dev promotion | golden becomes the running image, ledger entry first with the previous baseline, honest actor | golden holds `b20261113071011` and matches live; ledger `baseline.dev.victim-app` seq 2 `baseline_promoted`, `kind=auto`, approver `health-agent (scripted trigger via Claude Code, FINDINGS 21)`, evidence `scripted: true` plus the trigger text; the payload keeps the previous baseline (digest `eba81fad...`) | PASS |
| Prod approval | golden becomes the running image, ledger entry with your actor | golden holds `b20261113071011` in container and init container and matches live; ledger seq 5 `baseline_promoted`, `kind=approved`, approver `admin:dashboard-admin`, previous digest `822170a6...`; candidate key gone | PASS |
| Window safety | mode `test` after, dead-man observed it | ConfigMap `test`; dead-man END `ended_by=mode_returned_to_test` | PASS |
| CPU drift check (step 2 style) | plan lists CPU fields only, no image rollback | with 50m CPU held on prod/victim-app, incident `inc-20261119-154756-8f7eecf2` (`human_patch`) approved as a dry run: plan `candidates` and `drifted` are the two CPU fields only; patch ops restore CPU limit 50m to 500m and request 50m to 100m (plus the Executor's own rollout setting `maxUnavailable` 25% to 0). No image field. Executor outcome `DRY RUN: would have PATCH prod/victim-app` (`83_check_ledger.jsonl`). Step 2 for comparison: the plan then drifted only on the image fields and would have rolled the image back to `b20261111085903`. | PASS |
| Cleanup of the check | spec restored | drift reverted 15:48:40Z; CPU 100m/500m; template, replicas, strategy and field managers identical to before; only generation 19 to 21, revision 18 to 20, new pod name (my two patches); both new pending approvals rejected with note "step 7 CPU drift check"; pending now 1 (the owner's dry-run-approved dev item) (`85_check_diff.txt`) | PASS |

**Verdict: PASS.**

## Caveats
1. The dev and prod triggers and the benign assessment are scripted (`SCRIPTED-F5`); with live state the Health Agent would never have proposed either (FINDINGS 21). The prod approval and the mode flips are real dashboard actions.
2. Both golden records changed for real. The previous records are kept in the ledger payloads, so a rollback is possible.
3. The earlier dev dry-run entry (`baseline.dev.victim-app` seq 1, 15:28:43Z) names plain `health-agent` and has no scripted marker, because the marking was added after it was written. The ledger is append-only, so it stays; the real promotion entry (seq 2) is marked. An explanatory note can be appended on request.
4. The check created two new Fusion incident contexts and two pending approvals for prod/victim-app (a second one appeared 21 s after the first, FINDINGS 13 again). I rejected the approvals; the contexts stay `human_pending` until their 24 h TTL (FINDINGS 22), so a further prod baseline approval on victim-app would be blocked again until cleared.
5. The Executor's patch also resets `strategy.rollingUpdate.maxUnavailable` to 0; it is part of the plan, not an image change.
