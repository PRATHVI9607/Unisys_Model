"""Append-only explanatory note for the dev baseline ledger entry seq 1 (owner request, 2026-11-19), k3d-kubeheal only.

The entry `incidents/baseline.dev.victim-app/000001-baseline_promotion_dry_run.json` names the plain actor
`health-agent` although its trigger was scripted. The ledger is append-only, so the entry is not changed; this adds a
new entry that references it. Runs inside the health-agent pod (ledger credentials from its environment)."""
import json
import subprocess

CONTEXT = "k3d-kubeheal"
REMOTE = r'''
import json, sys
from agents.common.ledger import ledger_from_env
p = json.load(sys.stdin)
ledger = ledger_from_env()
keys = list(ledger.store.keys("incidents/baseline.dev.victim-app/"))
target = [k for k in keys if k.endswith("000001-baseline_promotion_dry_run.json")]
if len(target) != 1:
    raise RuntimeError("seq 1 dry-run entry not found exactly once: " + str(keys))
entry = ledger.append("baseline.dev.victim-app", "operator_note", {
    "actor": p["actor"], "reason": p["reason"],
    "references_sequence": 1, "references_key": target[0],
    "note": p["note"]})
print(json.dumps({"appended": entry.key, "sequence": entry.sequence, "references": target[0]}))
'''
SPEC = {
    "actor": "operator via Claude Code",
    "reason": "live test 2026-11-19, FINDINGS 21",
    "note": ("Explains sequence 1 (baseline_promotion_dry_run, approver 'health-agent', 2026-11-19T15:28:43Z): that "
             "entry was NOT written by a Health Agent decision. The trigger was scripted via Claude Code "
             "(F5/scripted_victim_baseline.py, phase dev-dry-run) because the live Health Agent route is blocked for "
             "victim-app by its 0.45 Security risk (FINDINGS 21). The function called is the real record_dry_run; the "
             "assessment (model_version SCRIPTED-F5) is scripted. Sequence 2 (baseline_promoted) carries the explicit "
             "scripted marker. Sequence 1 is left unchanged because the ledger is append-only."),
}

pod = subprocess.run(["kubectl", "--context", CONTEXT, "-n", "kubeheal", "get", "pods", "-l", "app=health-agent",
                      "-o", "jsonpath={.items[0].metadata.name}"], capture_output=True, text=True, check=True).stdout.strip()
proc = subprocess.run(["kubectl", "--context", CONTEXT, "-n", "kubeheal", "exec", "-i", pod, "--", "python", "-c", REMOTE],
                      input=json.dumps(SPEC), capture_output=True, text=True, timeout=90)
if proc.returncode:
    raise SystemExit("failed: " + proc.stderr[-1200:])
print(proc.stdout.strip().splitlines()[-1])
