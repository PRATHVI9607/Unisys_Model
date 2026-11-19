# Step 4: HMAC signed, unsigned, tampered, 2026-11-19

Window: `00_times.txt` (14:52:33Z to 14:52:56Z). Mode `test` before and after (read back), no enforce window. Cluster lock `docs/kubeheal/CLUSTER_LOCK.md` held for the window and set back to RELEASED (it is an untracked file convention, so it only guards against agents that respect it). Runner: `scripts/containment_hmac_smoke.py --timeout-s 60`, exit 0. The Secret value was never read or printed; only its name `kubeheal-containment-hmac` was shown.

| Check | Expected | Observed | Result |
|---|---|---|---|
| Signed | `dry_run`, `mode_test: nothing was written`, `mode_seen=test`, result HMAC valid | exactly that (`30_`) | PASS |
| Unsigned | `refused`, `invalid_hmac`, result HMAC valid | exactly that | PASS |
| Tampered | `refused`, `invalid_hmac`, result HMAC valid | exactly that | PASS |
| Independent view | the Security Agent itself agrees | agent log on `k3d-kubeheal-server-0`: `freeze dev/victim-app-... -> dry_run mode_test: nothing was written`, then two `refused invalid_hmac` (`51_`) | PASS |
| Cleanup | run-owned Redis keys removed | runner "Cleanup verified"; my scan finds no `kubeheal:contain:*` keys; request stream on server-0 back to length 0 | PASS |
| Cluster state | no freeze applied | dev `victim-app` snapshot IDENTICAL before and after (`50_`); the only ledger object written in the window is the 5-minute `rolling_snapshot_dry_run` timer entry | PASS |

**Verdict: PASS.**

Limits: this proves HMAC verification and refusal on the node-local containment channel in test mode, and that the signed request is answered with a signed dry-run. It does not exercise an applied freeze (that is step 9). The unit test `tests/test_containment_hmac_smoke.py` was not used and is not live evidence. The result HMACs are checked by the runner inside the agent container; I did not verify them separately.
