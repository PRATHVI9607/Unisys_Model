# Step 5: Invalid requests rejected, 2026-11-19

Window: `00_times.txt` (14:55:54Z to 14:56:17Z). Mode `test` before and after (read back), no enforce window. Cluster lock held for the window and set back to RELEASED. Runner: `docs/kubeheal/demo-evidence/F6/f6_signed_invalid_requests.py`, exit 0. Requests are signed inside the Security Agent container; the key was never read or printed. The runner is scripted input and says so (`scripted: true`).

| Case | Expected reason | Observed | Result |
|---|---|---|---|
| `bad_namespace` | `bad_namespace` | `refused`, `bad_namespace`, `frozen=0`, response HMAC valid | PASS |
| `unknown_action` (`wipe`) | `bad_action: 'wipe'` | `refused`, `bad_action: 'wipe'`, `frozen=0`, HMAC valid | PASS |
| `missing_field` (no pod UID) | `bad_pod_uid` | `refused`, `bad_pod_uid`, `frozen=0`, HMAC valid | PASS |
| `protected_label` | `namespace_protected` | `refused`, `namespace_protected: the namespace carries kubeheal/protected or is unknown`, `frozen=0`, HMAC valid | PASS |
| Independent view | Security Agent agrees | 4 matching `refused ...` lines in the agent log (`30_`, `security_agent_log`) | PASS |
| Namespace label restored | exact prior state | `dev` labels IDENTICAL before and after (`21_`, `51_`); runner `protected_label_restored=true` | PASS |
| Cluster state | unchanged | dev `victim-app` snapshot IDENTICAL; no `kubeheal:contain:*` keys left; no ledger object written in the window; mode `test` (`52_`) | PASS |

**Verdict: PASS** for the four live cases.

Not covered live (stated plainly): the plan and runbook also name stale and mismatched-UID requests. The runner does not send them. The code refuses them (`expired`, `pod_uid_mismatch` in `agents/security_agent/containment.py`) and the existing unit tests pass: `tests/test_containment_agent.py -k "expired or uid or mismatch or refuse"` gave 75 passed, 2 skipped (`60_`). That is UNIT evidence, not a live Security Agent result. Extending the live runner to send those two was not done (it would change a test script and needs the owner's approval).

Other limits: refusals are not written to the MinIO ledger (proof is the signed results and agent logs); a protected-namespace refusal depends on the namespace label watcher having seen the temporary label, which the runner waits for.

Update 2026-11-19 15:00Z: the stale and mismatched-UID cases were added and run live, see `RESULT_stale_and_uid.md` (both PASS, 6 of 6 invalid cases refused live).
