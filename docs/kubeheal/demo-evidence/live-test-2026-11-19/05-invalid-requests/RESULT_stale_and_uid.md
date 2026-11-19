# Step 5 extension: stale and mismatched-UID requests, 2026-11-19

New runner (the original four-case runner is unchanged): `docs/kubeheal/demo-evidence/F6/f6_signed_stale_and_uid_requests.py`. Unit tests: `tests/test_demo_f6_stale_uid_requests.py` (11 passed, `93_`).

Window: `00_times.txt` (14:59:43Z to 15:00:01Z). Mode `test` before and after, cluster lock held then released, signing inside the Security Agent container (key never read or printed), run-owned Redis keys removed. Allowed request age on the agent: 30 s (default, `CONTAIN_REQUEST_TTL_S` is not set).

| Case | Request | Expected | Observed | Result |
|---|---|---|---|---|
| `stale` | correctly signed freeze for the real pod, timestamp 120 s old (4 times the allowed age), sent now | `refused`, `expired`, `frozen=0` | `refused`, `expired`, `frozen=0`, response HMAC valid; agent log `refused expired` (`80_`) | PASS |
| `uid_mismatch` | correctly signed, fresh freeze naming the real pod and a well-formed but different pod UID | `refused`, `pod_uid_mismatch`, `frozen=0` | `refused`, `pod_uid_mismatch`, `frozen=0`, HMAC valid; agent log `refused pod_uid_mismatch` | PASS |
| Cluster state | unchanged | dev `victim-app` snapshot IDENTICAL, dev namespace labels IDENTICAL, no `kubeheal:contain:*` keys, request streams empty, no ledger write, mode `test` (`92_`) | PASS |

## All 6 invalid cases of step 5

| # | Case | Reason observed | frozen | Evidence | Result |
|---|---|---|---|---|---|
| 1 | bad namespace | `bad_namespace` | 0 | `30_runner_output.txt` | PASS |
| 2 | unknown action (`wipe`) | `bad_action: 'wipe'` | 0 | `30_runner_output.txt` | PASS |
| 3 | missing pod UID | `bad_pod_uid` | 0 | `30_runner_output.txt` | PASS |
| 4 | protected namespace | `namespace_protected: ...` | 0 | `30_runner_output.txt` | PASS |
| 5 | stale (replay of a valid request) | `expired` | 0 | `80_ext_runner_output.txt` | PASS |
| 6 | mismatched pod UID | `pod_uid_mismatch` | 0 | `80_ext_runner_output.txt` | PASS |

All six are live results from the Security Agent with valid response HMACs. Cases 1 to 4 ran 14:55 UTC, cases 5 and 6 at 14:59 UTC.

What the unit tests add (offline, not live evidence): the planned cases are fed to the real `ContainmentHandler` on a fake host in mode ENFORCE and are refused with nothing written; a mutation check on the same handler shows a fresh request with the real UID IS frozen and a 5 s old one is too, so the refusals come from the age and the UID, not from the harness (command output in this folder's step transcript, not saved as a file).

Limits: the stale case sends a request 120 s old; the exact boundary (30 s) is covered only by the existing unit tests (`NOW - 31 s` expires). The stale request makes the agent read the pod's cgroup state back (read-only); it was not frozen, so the reason is `expired` and not `expired_but_frozen`. Scripted input, labelled `scripted: true`.
