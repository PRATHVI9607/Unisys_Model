# FROZEN, 2026-11-20 08:30 IST (demo at 14:00 IST)

State: mode `test`, cluster lock RELEASED, no scratch objects (preflight check 11 PASS), no snapshot freeze held, everything committed on `demo`. Port-forwards (dashboard 8500, Grafana 3000) are deliberately still running for the 09:30 rehearsal. Hard stop for cluster changes stays 11:00 IST. Preflight: READY (11 pass, 1 warn, 0 fail), evidence `docs/kubeheal/demo-evidence/live-test-2026-11-19/17-cleanup/30_preflight_after_reset.txt`.

| Part | Topic | Status | Notes |
|---|---|---|---|
| 1 | What KubeHeal is | LIVE-OK (talk only, no cluster step) | diagram in ARCHITECTURE.md |
| 2 | Dashboard and Grafana tour | LIVE-OK | `demo.ps1 -Part 2` PASS (pages 200, Grafana ok); layout of the Grafana dashboard rendered overlapped in a headless browser, check it in your own browser |
| 3 | Kill switch in test mode | LIVE-OK | `demo.ps1 -Part 3` PASS; it holds the drift itself; my API call stood in for your Approve click, so the browser click is untested today |
| 4 | D-5 replay | LIVE-OK | `demo.ps1 -Part 4` PASS in about 10 s; part 5 needs it first |
| 5 | Full containment | LIVE-OK, rehearse once | the wrapped commands ran live twice (37 s and 40 s windows); the `demo.ps1 -Part 5` wrapper itself was not run live |
| 6 | Guardrails (HMAC, invalid, stale, M2) | LIVE-OK | `demo.ps1 -Part 6` PASS in about 11 s |
| 7 | Drift fix with approval, p99 rollback | Heal LIVE-OK (can end rolled back for a missing metric, both lines are in DEMO_SCRIPT.md); p99 rollback FALLBACK | dry run kept the heal; the scripted F10 canary failed once, so the rollback is shown from `F10/README.md` (4,407.69 ms); the `demo.ps1 -Part 7` wrapper was not run live |
| 8 | HPA load test | LIVE-OK | `demo.ps1 -Part 8` PASS twice (114,967 of 114,967 checks, p95 37.91 ms; HPA 2 to 8 to 2); takes about 7 minutes, start it and move on |
| 9 | Honest wrap-up | LIVE-OK (talk only) | FINDINGS_TABLE.md (34 findings) and SUMMARY.md |

What the owner must know:
1. Parts 5 and 7 open enforce windows through `demo.ps1` (dead-man armed, lock set, mode read back as test); say the sentence out loud. They are untested as wrappers, so the 09:30 rehearsal is their first run.
2. Part 7 needs your Approve click in the browser (and an optional Release snapshot freeze click for the freeze part 5 leaves behind); part 3 needs one Approve click too.
3. `reset_demo.ps1` refuses to run while a freeze is held: release it on the incident page first.
4. Staging containment breaker: allows 3 real containments per hour; the dry run used 1 (it expires within the hour).
5. One approval stays pending on purpose: your old dev item `inc-20261119-150321-a59739db` (preflight WARN 08); reject or leave it.
6. Two forensic snapshots are kept in `staging` on purpose (`kubeheal-forensic-f3-live-0a-data-inc-20261119-162006-81f2c496`, `kubeheal-forensic-f3-dry-1-data-inc-20261120-015914-0602e9ed`); do not run `f3_window.py cleanup` for those two runs.
7. Step 11 is PARTIAL (not the same incident run twice); steps 8 and 13 are PARTIAL (see SUMMARY.md).
8. `work` was not touched: `demo` is 113 commits ahead and a fast-forward is possible, but that would put demo-only files on `work`; decide after the demo. Nothing was pushed.
