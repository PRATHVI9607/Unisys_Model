"""Read-only counterfactuals on the shipped security bundle (no cluster access, no training): is the idle 0.45
caused by the window having no events (missing syscall features), or by something about victim-app itself?"""
import json
from kubeheal.ml.bundle import ModelBundle
from kubeheal.features.security import security_features, SYSCALL_GROUPS

b = ModelBundle.load("models/bundles/security")
first = {g: sorted(names)[0] for g, names in SYSCALL_GROUPS.items()}
print("syscall group -> name used:", first)

def run(name, f):
    p = b.predict(b.restrict(f), explain_risk=0.0)
    d = p.model_dump() if hasattr(p, "model_dump") else dict(p.__dict__)
    pr = {k: round(float(v), 4) for k, v in (d.get("probabilities") or d.get("probs") or {}).items()}
    tf = [(x["feature"], x["value"], round(x["contribution"], 2)) for x in [x if isinstance(x, dict) else x.model_dump() for x in (d.get("top_factors") or [])][:4]]
    print(f"\n{name}\n  label={d['label']} risk={d['risk']:.4f} set={d.get('prediction_set')} probs={pr}\n  top SHAP: {tf}")

def ev(group, path, n=1):
    return [{"syscall": first[group], "path": path} for _ in range(n)]

W = 60.0
base = security_features([], [], W, 0.0, 0.0)
run("1. eventless window (what the quiet path sends)", base)

zeros = dict(base)
for k, v in zeros.items():
    if v is None and (k.startswith("frac_") or k.startswith("recent_")):
        zeros[k] = 0.0
run("2. same window, but every missing frac_* / recent_* set to 0.0 instead of missing", zeros)

run("3. one read event", security_features(ev("read", "/app/a.txt"), [], W, 0.0, 0.0))

mixed = ev("read", "/app/a.txt", 20) + ev("read", "/app/b.txt", 6) + ev("write", "/var/log/app.log", 2)
run("4. 28 Falco-style events: 26 open_r (open for read) over 2 files + 2 open_w (open for write) on a log file",
    security_features(mixed, [], W, 4096.0, 1200.0))

creates = ev("open", "/app/new_%d" % 0, 6) + ev("read", "/app/a.txt", 20)
run("4b. 26 events including 6 `creat` (file creation) calls - NOT an ordinary read-only window",
    security_features(creates, [], W, 0.0, 0.0))

reads = ev("read", "/app/a.txt", 30)
run("5. 30 open_r events on one file", security_features(reads, [], W, 0.0, 0.0))
