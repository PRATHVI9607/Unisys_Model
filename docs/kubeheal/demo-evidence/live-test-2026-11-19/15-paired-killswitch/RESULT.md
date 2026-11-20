# Step 11: paired kill switch (same scripted alert in test, then enforce), 2026-11-19 and 2026-11-20

No new enforce window was opened for this step. The pair is the `rehearse` (test) and `window` (enforce) runs that steps 9 and the dry run already made, in this order on the SAME scratch pod and with the SAME scripted alert (same model fields, risk 0.95, set `["ransomware"]`); only the mode differs. The incident ids differ because they are derived from the alert time.

| | Pair 1 (step 9, `f3-live-0a`) | Pair 2 (dry run, `f3-dry-1`) |
|---|---|---|
| Test mode run | incident `inc-20261119-161937-2ccc3073`, `auto_contain dry_run=true`, `executed_contain` = `DRY RUN: would have CONTAIN staging/f3-live-0a-569df998f5-85k2x (request_freeze, forensic_snapshot, create_quarantine_policy, label_pod)` (`09-containment/20_rehearse_test_mode.txt`) | incident `inc-20261120-015851-13c51976`, 7 ledger entries: `detection`, `scores`, `decision` (`dry_run True`), `request_accepted`, `blocked` (step `request_freeze`), `result`, `executor_result`, both saying `DRY RUN: would have CONTAIN staging/f3-dry-1-5d75cfb846-c78j2 (...)` (`pair2_test_ledger.txt`) |
| Enforce run | incident `inc-20261119-162006-81f2c496`, `dry_run=false`, 42 entries, `contained` then `restored` (`09-containment/50_ledger_window.jsonl`) | incident `inc-20261120-015914-0602e9ed`, `decision dry_run False`, 42 entries, `contained` then `restored` (`pair2_enforce_ledger.txt`) |

## Planned versus applied
- **Planned (test):** the Executor accepted the request, reached the first write (`request_freeze`), the kill-switch gate **blocked** it (`blocked`), and the run ended with one line naming the four actions it would have taken: request_freeze, forensic_snapshot, create_quarantine_policy, label_pod. Nothing after the gate ran (no restore is planned in a dry run: the restore request exists only after a real `contained`).
- **Applied (enforce):** the same four actions each appear as `intent_*` then a result entry (`freeze_confirmed`, `forensic_snapshot_created`, `quarantine_policy_created`, `pod_labelled`), then `contained`, followed by the restore chain (scale to zero, restored PVC from the pre-attack snapshot, repoint and pin, scale back, entropy check, lift quarantine) and `restored`.
- **Difference in size:** 7 entries in test, 42 in enforce, and the 7 are the same up to the first write. Test mode wrote ledger entries only (the ledger is the Record stage, which still runs in test).

## Result
| Check | Expected | Observed | Result |
|---|---|---|---|
| Same input, different mode | decision identical apart from `dry_run` | adjusted score 0.95 in both; `dry_run` True versus False; but separate incidents, not one incident run twice | PARTIAL |
| Test mode planned equals the first actions applied | the four planned actions are the first four applied | yes in both pairs (names match) | PASS |
| Test mode wrote nothing to Kubernetes | one `blocked` at the first write, no `intent_*` entries | pair 2 ledger has `blocked` and no `intent_*`; pair 1 line shows the DRY RUN outcome; the scratch objects of the rehearsal were not diffed | PASS for the ledger, not measured as a cluster diff |
| Mode afterwards | `test`, dead-man observed | yes for both enforce windows (37 s and 40 s) | PASS |

**Verdict: PARTIAL** (owner ruling 2026-11-20). The two pairs were different incidents (a test-mode rehearsal and a separate enforce run, with different incident ids), not the same incident run twice, so this is not the paired comparison as planned. It is a ledger-level comparison of two real test/enforce pairs of the same scripted alert, and it does show planned (7 entries, a `blocked` gate, one DRY RUN line) versus applied (42 entries).

## Caveats
- The pairs use a scripted alert on a scratch workload (Falco is absent); this is the kill switch, not detection.
- The incident ids differ between the test and the enforce run of a pair; "same incident" here means the same scripted alert and pod.
- I did not capture a before and after Kubernetes diff around the rehearsal itself; the cluster-level no-write proof for test mode is `02-killswitch/31_before_after.diff` (step 2) and the unit tests, not this pair.
- Related: the global mode is also checked in the Security Agent (it did not freeze in test, `04-hmac`, `frozen=0`).
