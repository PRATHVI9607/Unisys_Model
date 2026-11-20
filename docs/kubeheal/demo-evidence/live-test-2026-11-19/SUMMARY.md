# KubeHeal live test on k3d-kubeheal: summary (2026-11-19 and 2026-11-20)

Repo `C:\My_projects_1\cLOUD\Unisys_Model`, branch `demo`, cluster `k3d-kubeheal` only, never pushed. Images were rebuilt from demo HEAD with an image label and a pod annotation for the commit (`11e4683`, Helm revision 18). Mode was `test` except for logged, announced enforce windows, each with an independent dead-man switch, and was read back as `test` after each. Run by Claude Code; the owner clicked in steps 6, 7, 8 and 10, the dry run of part 7, and made the decisions recorded in the step files. Detail for every step is in its folder; the 34 findings are in `FINDINGS.md` and ranked in `docs/kubeheal/demo/FINDINGS_TABLE.md`.

| # | Step | Verdict | Evidence |
|---|---|---|---|
| 1 | Start, checks, tour of dashboard and Grafana | PASS | `00-preflight/`, `01-tour/RESULT.md` |
| 2 | Kill switch in test mode (live incident, zero KubeHeal writes) | PASS | `02-killswitch/RESULT.md` |
| 3 | D-5 replay (real model score of a recorded trace, dry-run decision) | PASS | `03-d5-replay/RESULT.md` |
| 4 | HMAC: signed accepted (dry run), unsigned and tampered refused | PASS | `04-hmac/RESULT.md` |
| 5 | Invalid requests: 4 cases, plus stale and wrong pod id (6 of 6 refused live) | PASS | `05-invalid-requests/RESULT.md`, `RESULT_stale_and_uid.md` |
| 6 | Policy gates: M2 ambiguity to human, D1 edges, rule rollback needs a fresh Security response | PASS (first attempts missed the gate for a reason recorded in the file) | `06-policy-gates/RESULT.md` |
| 7 | Baseline promotion (dev automatic, prod by owner approval, both with a scripted trigger) | PASS (needed operator releases of stale contexts and a veto, FINDINGS 22 to 25) | `07-baseline/RESULT.md` |
| 8 | Drift heal on the human path | PARTIAL: the owner approved and the Executor patched, but the canary rolled the heal back on a zero before reading (FINDINGS 28). A retry in the 2026-11-20 dry run, with traffic first, was kept | `10-human-heal/RESULT.md`, `12-dry-run/RESULT.md` |
| 9 | Full ransomware containment | PASS: 42-entry chain, entropy scan clean, mode test afterwards; 8 high-entropy files ARE written to the pod volume at T0 and the restore is from the pre-T0 snapshot into a new volume | `09-containment/RESULT.md` |
| 10 | Dashboard freeze release (never exercised before) | PASS: owner click in an enforce window, ledger entry before key removal, nothing else deleted | `11-freeze-release/RESULT.md` |
| 11 | Paired kill switch (the same incident in test, then enforce) | **PARTIAL.** Not the paired comparison as planned: the two pairs are different incidents (a test-mode rehearsal and a separate enforce run of the same scripted alert, with different incident ids), not one incident run twice. What exists: a ledger-level comparison of the two pairs (7 entries ending in a `blocked` gate versus 42 applied); no new window was opened and there is no cluster diff around the rehearsal | `15-paired-killswitch/RESULT.md` |
| 12 | HPA load test with Grafana screenshot | PASS: 99,874 of 99,874 checks, HPA 2 to 8 to 2; one run; p95 56.92 ms (the 2026-11-13 run had 37.9 ms) | `13-hpa-load/RESULT.md` |
| 13 | Final review and cleanup | PARTIAL: ledger review, Falco feasibility (read-only) and the restart question done; scratch cleanup waits for `reset_demo.ps1 -Apply` after its plan is approved; the step 8 executor escalation is still open | `16-final-review/` |

Final ledger review (`16-final-review/30_incident_review.txt`): 144 incidents listed, 73 created on 2026-11-19 or 2026-11-20 (40 rejected, 30 with no approval step such as containments and replays, 2 approved, 1 pending: the owner's old dev dry-run item left on purpose). The escalation stream holds 17 entries.

## What was exercised and what was not
- Real: Security scoring of a replayed trace, Fusion decisions, the Executor and its kill-switch gate on every write, signed containment requests, dashboard approvals and releases, canary patches, the ledger, the HPA.
- Scripted: the replayed attack trace (Falco absent), the containment alert, the M2 and rule-rollback inputs, the baseline trigger, the drift injection and the traffic. The attack on the scratch volume is random bytes.
- Not run live: `docs/kubeheal/demo/demo.ps1` parts 5 and 7 as wrappers (the wrapped commands were run live), the p99 rollback on 2026-11-20 (FALLBACK, see below), anything on a real node or cloud cluster, Falco, key rotation, Redis loss.

## Top findings (full list `docs/kubeheal/demo/FINDINGS_TABLE.md`)
- **27 / 17 / 21:** every idle workload scores a standing 0.45 Security risk, so no health-only automatic patch or baseline promotion can fire; the demo uses the human path.
- **28 / 34:** the drift canary's throttle input is unreliable in both directions: a before value of exactly 0.0 rolled back a good heal (2026-11-19), and sparse cAdvisor samples make the reading sometimes missing (3 to 7 percent of reads), which rolled back the scripted F10 heal on 2026-11-20 ("missing after patch"). That is fail-safe, but it means the live canary outcome depends on chance. No shipped-code change was made (owner decision).
- **8 / 22 / 23 / 25:** the baseline design treats a normal rollout as drift and has 24-hour blocks (rejected incidents, vetoes) with no operator control.
- **29 / 31:** enforce also starts the snapshot scheduler, and releasing a freeze needs an enforce window.

## Demo status per part (details in `docs/kubeheal/demo/DEMO_SCRIPT.md`)
Part 1 talk only. Parts 2, 3, 4, 6 LIVE-OK and run through `docs/kubeheal/demo/demo.ps1`. Part 5 LIVE-OK (the wrapped commands ran live twice). Part 7 LIVE-OK for the heal, FALLBACK for the p99 rollback (saved 2026-11-13 evidence, 4,407.69 ms, rolled back in window 1). Part 8 LIVE-OK. Part 9 talk only.

## Process notes
- `docs/kubeheal/demo/FINDINGS_TABLE.md` and the draft of this summary were written by the main session, not by the evidence-findings subagent: that subagent's attempt to write its two `.md` files was refused by the harness, so its text was returned as a message and I rebuilt the table from `FINDINGS.md` myself. Its other deliverable (`scripts/check_evidence_refs.py` with tests) was reviewed and merged.
- A bug of mine (a comment swallowing the `ctx` line in `F7/scripted_m2_gate_run.py`, introduced after its first live run) was found only by the dry run and fixed with a regression test.
