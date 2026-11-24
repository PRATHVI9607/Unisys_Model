# Presenter scenario inventory

All live actions use `k3d-kubeheal`; the host launcher accepts fixed identifiers only. The k3d cluster and its persistent volumes are not rebuilt by these buttons. Recorded evidence is historical, not a new run.

| Segment | Entry point | Changes and verification | Existing cluster / console |
|---|---|---|---|
| Status / common preflight | `demo/scripts/demo.ps1 -Action status`; `docs/kubeheal/demo/preflight.ps1` | Reads mode, workload and services; preflight checks readiness and stream state. | Existing cluster. Console reads nodes, mode and CPU; the full preflight remains a host script. |
| F1 safety tests | pytest suite; `F1/F1_safety_status_2026-11-13.md` | Local fixture tests, no cluster writes; check test results. | Previous run in console. |
| F2 D-5 replay | `scripts/d5_replay_runner.py` | Creates a run-owned trace ConfigMap, rolls Security Agent and restores it; checks event, Fusion action and cleanup in test mode. | Replay fixture button. |
| F3 containment and restore | `F3/f3_window.py prep`, `rehearse`, `window` | Creates scratch workload, PVC and snapshots; actual containment/restore needs enforce window; ledger and scan verify. | Previous run; manual enforce window and cleanup required. |
| F4 authentication | `scripts/containment_hmac_smoke.py` | Sends signed/unsigned/tampered freeze requests, checks signed results, cleans owned entries. A real signed request could actuate if mode changes. | Previous run; exclusive cluster lock required for live use. |
| F5 baseline promotion | `F5/scripted_baseline_run.py` | Changes scripted workloads and baseline candidates; verify ledger and approval. | Previous run; enforce window and manual approval required. |
| F6 validation | `F6/f6_signed_invalid_requests.py` | Sends signed invalid requests, temporarily changes and restores dev protection label; verifies signed refusals and cleanup. | Run request validation in test mode. |
| F7 prediction-set gate | `F7/scripted_m2_gate_run.py` | Scripted model inputs through Fusion; writes a pending approval and ledger; compares multi-label and single-label decisions. | Run scripted policy gate; operator must review the newly created approval. Other D1/rollback cases remain previous-run evidence. |
| F8 dashboard operations | Dashboard and `docs/kubeheal/demo/demo.ps1 -Part 2` | Read pages; approve/reject/mode controls require operator authentication. | Console links dashboard; previous-run evidence. Operator controls remain manual. |
| F9 kill switch | Dashboard control / `demo.ps1 -Part 3` | Mode changes and approvals need operator; paired test/enforce comparison not measured. | Previous run; manual operator and enforce window required. |
| F10 drift and rollback | `demo/scripts/demo.ps1 -Action drift` and `-Action reset`; `F10/scripted_canary_run.py` | Drift temporarily patches victim CPU and resets it; scripted canary/rollback uses enforce. | Run configuration drift and scoped reset in test mode; canary/rollback previous run. |
| Health metrics | `demo/scripts/verify_health_queries.py` | Sends traffic including disk writes, then checks each Prometheus query. | Verify health metrics button. |
| F11 autoscaling | `demo/scripts/hpa_load.ps1` | Creates run-owned job, ConfigMap and NetworkPolicy, applies scoring load, checks HPA and cleans resources. | Run autoscaling demo; samples show current and desired replicas. |
| F12 fresh acceptance | `demo/k3d/up.ps1` on a separate cluster | Builds a separate cluster and exercises install; verification and cleanup in U6 evidence. | Previous run only; requires separate cluster. |
| F13 evaluation | P11 runners and coverage report | Several evaluations and recovery experiments; E3-E6 and V5-E1 not measured. | Previous run; not all runners are safe on the existing cluster. |

`demo/k3d/up.ps1`, image builders, `scripts/install.sh`, `scripts/reset.sh` and `scripts/seed_demo.sh` are setup or teardown, not presenter buttons. `deadman_test_mode.ps1`, `demo_helpers.py`, `baseline_tool.py`, `ledger_check.py`, `rbac_check.py`, `minio_secret.ps1`, and `thaw_pod.py` are safety, administrative or diagnostic helpers, not independent presentation scenarios. `demo/scripts/k6_health_model.js` is a load-job payload, not a standalone presenter runner.
