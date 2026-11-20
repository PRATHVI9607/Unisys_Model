# KubeHeal findings table (live test 2026-11-19 and 2026-11-20)

Source of truth for each row: `docs/kubeheal/demo-evidence/live-test-2026-11-19/FINDINGS.md` (same ids). Severity rubric: **High** = undermines a demo claim or a safety property, or makes a result depend on chance; **Medium** = misleads an operator or needs a manual workaround; **Low** = cosmetic, observational, or already fixed. "Live" = observed on the running system; "scripted" = found while using a scripted trigger. No row is fixed unless it says Done.

Counts: 34 findings, 8 High, 5 Medium, 21 Low.

| id | title | severity | live or scripted | demo impact | future fix |
|---|---|---|---|---|---|
| 1 | human_resolution ledger entries not shown in the dashboard | Medium | live | A resolved escalation still looks open; mention if asked | Render the human_resolution step in the incident view |
| 2 | Two 2026-11-11 escalations are view-only (status none) | Low | live | Part 2 shows one: say it has no approve or reject control | Give escalation-only incidents an approval status or label them |
| 3 | Image to commit was only inferred from a timestamp tag | Low | live | None (fixed: image label and pod annotation, commit 11e4683) | Done |
| 4 | demo/k3d/images.ps1 on work is an older version | Low | n/a | None | Merge demo into work deliberately |
| 5 | Fusion lacked the Redis consumer-group retry before the rebuild | Low | live | None (resolved by the rebuild) | Done |
| 6 | Grafana panel Queue depth and stream lag can never show data | Medium | live | Do not show that panel (parts 2 and 8) | Set the two gauges in the agents |
| 7 | Every Fusion or Executor start writes a not available to test mode_change | Low | live | Restarts look like mode changes in the history table (part 3) | Skip the entry on a clean start |
| 8 | Baseline image differs from the running image, so a heal would roll the image back | High | live | Parts 3 and 7 depend on the baseline having been promoted by hand | Propose a baseline candidate after a healthy rollout, human approved |
| 9 | A dry-run approval does not close the incident | Low | live | Part 3 leaves an item pending; demo.ps1 rejects its own | Show a dry-run approved state |
| 10 | Two ledger writers can share one sequence number | Low | live | None | Single sequence allocator |
| 11 | Fusion confidence 1.14 is an adjusted score, not a probability | Low | live | Part 4: say it is not a probability | Rename the field |
| 12 | D-5 runner rolls all three Security Agent pods | Low | live | Part 4: short sensing gap on every node | Patch only the victim's node |
| 13 | One degradation raises many near-identical approvals (about every 20 s) | Medium | live | Parts 3 and 7: the list fills; demo.ps1 rejects duplicates | De-duplicate approvals per workload |
| 14 | Dashboard asks for the admin token on every page | Low | live (owner report) | Paste the token on each click page | Keep the token for the tab |
| 15 | Target line says pod not available for Deployment-level incidents | Low | live (owner report) | Cosmetic, part 2 | Show the Deployment name |
| 16 | M2 rationale does not name the ambiguous set when the score band decides first | Low | live | Part 6 is narrow; the M2 case names the set | Always append the set to the rationale |
| 17 | Standing Security risk 0.45 blocks every health-only automatic patch | High | live | Parts 3 and 7 use the human path; expect the question | See finding 27 |
| 18 | Dev tier multiplier 0.7 cannot reach the 0.85 auto threshold | Low | live (code) | Score path never acts in dev | Revisit tier multipliers or thresholds |
| 19 | Approve and reject accept an empty note | Low | live | None | Require a reason like the freeze release |
| 20 | Pending list does not distinguish dry-run approved items | Low | live | Part 3 | Same fix as finding 9 |
| 21 | The 0.45 also blocks baseline promotion and prod candidates | High | live | Baselines were promoted by a scripted trigger | See finding 27 |
| 22 | Rejected or executed incidents block baseline approval for 24 h | High | live | Demo cleanups reject approvals on prod/victim-app, which re-creates this block; no baseline step is in the demo | Close the Fusion context on reject |
| 23 | A transient warm-up verdict vetoes the new spec for 24 h | High | live | None in the demo | Veto expiry or an operator control |
| 24 | Dashboard 409 text hides the real reason | Low | live | None | Show the candidate blocker text |
| 25 | No operator control to clear a stale veto or Fusion context | Medium | live | A direct Redis edit was needed on 2026-11-19 | Admin action with ledger entry first |
| 26 | baseline_promoted ledger entry always says applied: false | Medium | live | Audit caveat if the ledger is shown for baselines | Append a promotion-applied entry |
| 27 | Investigation: 0.45 is every idle workload, from an eventless window with Falco absent | High | live | Part 9 and examiner question 6 | Idle windows in training, a no-signal path, or revisit the ceilings (owner decision) |
| 28 | Canary rolls back a good heal when the before throttle reading is exactly 0.0 | High | live | Part 7 result depends on the before window; traffic first | Noise-floor, tolerance band or warm-up in the rule |
| 29 | Enforce also starts the rolling-snapshot scheduler | Low | live | Each window leaves snapshots behind | Document, or scope the scheduler |
| 30 | A rolled-back patch leaves the drift and an open escalation | Low | live | Part 7 rollback outcome needs a manual revert | Operator control to revert or re-approve |
| 31 | Releasing a snapshot freeze needs an enforce window | Low | live | Part 5 leaves a freeze; reset_demo refuses while held | Allow a ledgered release in test, or auto-release after a clean restore |
| 32 | F3 runner default source event expires after about 22 h | Low | scripted | demo.ps1 passes a fresh event from part 4 | Pick the newest scored D-5 event automatically |
| 33 | M2 runner bug was found only by running it live | Low | scripted | Fixed with a regression test | Smoke-run in-pod scripts in CI against a fake |
| 34 | Canary throttle reading is sometimes missing (sparse cAdvisor samples vs a 30 s rate range) | High | live | Part 7 may roll back for a missing metric; p99 rollback is FALLBACK | Longer range or a fallback metric for throttle (Executor change, owner decision) |
