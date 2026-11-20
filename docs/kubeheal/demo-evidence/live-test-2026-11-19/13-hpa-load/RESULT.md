# Step 12 / demo part 8: HPA load test, 2026-11-20 (mode test, no enforce window)

Command (as in `docs/kubeheal/DEMO_RUNBOOK.md` F11): `pwsh -File .\demo\scripts\hpa_load.ps1 -Vus 32 -DurationSeconds 90 -SampleSeconds 10 -ScaleDownWaitSeconds 330`. Full output `10_hpa_load_output.txt`. Run 07:51 to 07:58 IST (02:21 to 02:28 UTC); the script returned in about 7 minutes because the HPA scaled down inside the wait (the 2026-11-13 run took 12 min 29 s).

| Check | Observed | Result |
|---|---|---|
| Mode | `test` before; the script asserts it twice; no enforce window was opened | PASS |
| k6 checks | 99,874 of 99,874 passed (includes 5 warm-up requests, which the script discloses), 0 failed requests | PASS |
| Latency | median 24.89 ms, p90 46.33 ms, p95 56.92 ms, max 270.19 ms, 1,042 requests/s | recorded |
| HPA | 2 replicas, then desired 4 at 07:51:43, 7 at 07:51:53, 8 at 07:52:14 (current 8 by 07:52:24), back to 2 after load: desired 2 at 07:57:57, current 2 at 07:58:17 | PASS (2 to 8 to 2) |
| Grafana | panel "Available KubeHeal replicas" shows the kubeheal-inference line going 2, 4, 7, 8 and back to 2 (`31_grafana_available_replicas.png`; panel only, the full dashboard layout rendered overlapped in the headless browser, `30_grafana_kubeheal_overview.png` is kept as a record of that) | PASS |

## Second run, through `demo.ps1 -Part 8` (08:17 to 08:24 IST, nothing else running on the cluster)
`../14-demo-ps1/part8.txt` and the saved log under `docs/kubeheal/demo-evidence/demo-runs/`: 114,967 of 114,967 checks passed, 0 failed requests, p95 37.91 ms, HPA peak desired 8 and back to current 2; about 7 minutes; `PART 8: PASS`. This run matches the 2026-11-13 figures (p95 37.9 ms), which supports the reading that the higher p95 of the first run came from my concurrent read-only probes.

## Caveats
- One run on one machine; synthetic scoring traffic on the model tier only, not the incident pipeline. p95 is higher than the 2026-11-13 run (56.92 ms against 37.9 ms) and the request count is lower (99,874 against 113,873); the second run (above) suggests the cause. Read-only traffic generators from my FINDINGS 34 probe started about 10 seconds before the load stage ended, so the runs are not strictly comparable.
- The Grafana screenshot was taken through a local header-injecting proxy (`docs/kubeheal/demo/grafana_header_proxy.py`), so the password was never typed, printed or sent through a tool input; the proxy was stopped afterwards.
- The panel "Queue depth and stream lag" still has no data (FINDINGS 6).
