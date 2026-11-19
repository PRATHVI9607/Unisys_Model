# Step 6: Policy gates (M2, D1 10x, rule rollback), 2026-11-19

Window: `00_times.txt` (15:03:16Z to 15:18:25Z, including the owner's dashboard actions and an M2 rerun). Mode `test` throughout, no enforce window. All inputs are scripted and labelled so; this proves the policy gates, not model quality. No write to Kubernetes: dev and prod `victim-app` snapshots IDENTICAL before and after (`70_`), no write-type ledger step in any incident of this step.

Runners (new files, the original F7 runner is unchanged): `F7/scripted_fusion_policy_run_param.py` (tests: `tests/test_demo_f7_param_runner.py`, 12), `F7/scripted_m2_gate_run.py` (tests: `tests/test_demo_f7_m2_gate.py`, 8).

| Case | Expected | Observed | Result |
|---|---|---|---|
| M2 (prod, final) | human decision, rationale names the multi-label set; same input with a one-label set auto-patches | live chain, incident `inc-20261119-151729-3958c737`: `human_patch`, adjusted 1.188, rationale "Automatic action blocked: prediction set is not exactly one label (health_set=['degraded', 'benign'], sec_set=['benign']); an automatic action needs a one-label set. Human approval required." Twin (same captured input, only the set changed to `["degraded"]`): `auto_patch`. Dev control (single label, dev tier): `human_patch`, "Medium confidence", 0.693. (`61_`, `62_`) | PASS |
| Rule rollback, no fresh Security response | human, Q1 reason | dev incident `inc-20261119-150321-a59739db`: `human_patch`, rationale "Rule-based rollback candidate (policy:cpu_cut_10x, policy:memory_cut_10x). Automatic action blocked: no fresh Security Model response to confirm security risk below 0.4 (Q1: escalate to a human). Human approval required." | PASS |
| Rule rollback with fresh scripted Security response | queued, dry run, rule path | incident `inc-20261119-150321-e9d38788`: `auto_patch`, `dry_run=true`, `rule_path=true`; Executor `plan_refused` then `escalated:no_drift_at_fields` because live dev/victim-app has no real drift (`33_`) | PASS for the policy; the Executor made no plan (see caveats) |
| D1 edges | fire at 500m to 50m and 320Mi to 32Mi, not just inside | 8 of 8 as expected: fires at 50m and 32Mi; does not fire at 51m, 33Mi; extra isolating cases 450m to 50m, 300Mi to 32Mi (ratio too small at the floor) and 1000m to 100m, 1024Mi to 102Mi (above the floor) do not fire (`30_`) | PASS |

## Owner actions in the dashboard UI (not scripted)

| Time (UTC) | Incident | Actor | Ledger entry | Outcome |
|---|---|---|---|---|
| 15:13:47 | `inc-20261119-150321-a59739db` (rule rollback, no fresh Security) | `admin:dashboard-admin` | seq 5 `dry_run_approved` (`dry_run=true`, `mode=test`, `exec_stream_id=1795101227446-0`, `note=null`) | Executor `request_accepted` (`dry_run_requested=true`), `plan_refused`, `executor_escalation` and `executor_result` = `escalated:no_drift_at_fields:/spec/template/spec/containers/0/resources`. Nothing written. The incident stays in the pending list (a dry-run approval does not close it, FINDINGS 9). |
| 15:13:59 | `inc-20261119-150321-4936ae8c` (first M2 case, dev) | `admin:dashboard-admin` | seq 5 `rejected` (`rejected_by=admin:dashboard-admin`, `note=null`) | resolved |

Evidence: `40_ledger_after_*.jsonl`.

**Verdict: PASS**, with the history stated plainly: the first M2 case did not isolate the gate (dev tier, adjusted 0.693, in the human band). My first prod attempt also missed it, because Fusion paired the event with the standing Security risk of 0.45 (above the 0.4 ceiling), so the health-only branch holding the M2 gate was skipped (`60_m2_attempt1_missed_security_ceiling.json`, FINDINGS 17). The third attempt pairs the event with a scripted calm Security response and isolates it.

Caveats:
1. The calm Security response in the M2 and Q1-fresh cases is scripted. With live Security state, victim-app cannot auto-patch from the score path at all (FINDINGS 17).
2. The fresh rule case produced a policy decision and a dry-run request, but the Executor refused to plan because the scripted event claims drift that is not on the live Deployment; that is correct behaviour and an escalation entry exists on `kubeheal.escalations` for dev/victim-app.
3. The M2 runner's first two outputs print a wrong `incident_id` and a null `action_state` (it derived the id from the health event; Fusion derives it from the Security event). Fixed in the file after the live run and covered by a test; the ledger (`62_`) is authoritative and the fix was not re-run live, to avoid another pending approval.
4. Pending approvals now 12 (`71_approvals_now.json`): 9 `prod/victim-app` strays from 14:29 to 14:32 UTC (FINDINGS 13), my two prod M2 attempts (`inc-20261119-151640-b2058ebd`, `inc-20261119-151729-3958c737`) and the dry-run-approved dev item. None are resolved by script.
