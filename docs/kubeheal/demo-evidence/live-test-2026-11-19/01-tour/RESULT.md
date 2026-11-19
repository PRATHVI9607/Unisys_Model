# Step 1: Dashboard and Grafana tour, 2026-11-19 (read-only)

Window: see `00_times.txt`. Mode `test` before and after, no writes to the cluster, ledger or Redis.

| Check | Expected | Observed | Result |
|---|---|---|---|
| Dashboard approvals page | loads, shows kill switch in `test`, history, incident list | loaded; mode `test (dry run, no cluster writes)`; history table; 71 incidents listed (50 `none`, 21 `rejected`); 0 pending | PASS |
| Incident page `inc-20261111-064007-dc7779a4` | timeline, freeze card | one ledger entry `fusion_escalation` (health_model_unavailable); freeze card "No rolling-snapshot freeze is held"; approval status `none`; score and chain fields show "not available" because the incident only holds the escalation record | PASS |
| Baseline candidates page | loads, no pending | loaded, 0 candidates | PASS |
| Grafana | healthy, KubeHeal Overview present, current pods visible | health `ok` (v11.2.2); dashboard `kubeheal-overview` with 7 panels; replicas panel 6 series; in-flight 10 series; Prometheus `up=1` for all 9 KubeHeal pod targets (no scratch workloads) | PASS |
| Empty panels | none expected | 6 queries return no series: 4 rate panels (no events in last 5 min, expected) and queue depth / stream lag (never exported, see FINDINGS 6) | PASS with observations |

Not done: the Grafana browser screenshot. Logging in would put the Grafana password into the tool transcript, so Grafana was checked through its API and left for the owner's own browser tour at http://localhost:3000.

Evidence: `10_` to `15_` dashboard API, `20_` to `23_` dashboard screenshots and snapshot, `30_` to `34_` Grafana.
