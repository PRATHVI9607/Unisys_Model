"""Read-only offline reproduction of the idle victim-app Security score (no cluster access, no training).

Loads the shipped bundle models/bundles/security (model_version security-5.0.0-c6fa12d8, the one the live events
carry) and scores the feature window the Security Agent's quiet path builds when Falco is absent: no syscall events,
real /proc counters. Prints probabilities, risk, label, prediction set and the TreeSHAP factors."""
import json, sys
import numpy as np
from kubeheal.ml.bundle import ModelBundle
from kubeheal.features.security import security_features

b = ModelBundle.load("models/bundles/security")
meta = b.meta
print("model_version", meta["version"], "| labels", meta["labels"], "| class_risk", meta["class_risk"])

def show(name, net, wr, window_s=60.0):
    f = security_features([], [], window_s, wr, net)       # (events, entropy, window_s, bytes_written, net_bytes_out)
    present = {k: v for k, v in f.items() if v is not None}
    missing = [k for k, v in f.items() if v is None]
    p = b.predict(b.restrict(f), explain_risk=0.0)      # the service restricts the dict to the bundle's 40 features
    d = p.model_dump() if hasattr(p, "model_dump") else dict(p.__dict__)
    print(f"\n=== {name}: net_out_bytes={net} write_bytes={wr} window_s={window_s}")
    print(" features present:", present)
    print(" features missing:", len(missing), "of", len(f))
    print(" label:", d.get("label"), "| risk:", round(d.get("risk"), 4), "| prediction_set:", d.get("prediction_set"),
          "| uncertain:", d.get("uncertain"))
    probs = d.get("probs") or d.get("probabilities")
    if isinstance(probs, dict): print(" probs:", {k: round(float(v), 6) for k, v in probs.items()})
    elif probs is not None: print(" probs:", dict(zip(meta["labels"], [round(float(x), 6) for x in probs])))
    else: print(" prediction keys:", sorted(d))
    tf = d.get("top_factors") or []
    print(" top factors (SHAP toward the predicted class):")
    for x in tf[:8]:
        x = x if isinstance(x, dict) else x.model_dump()
        print("   ", x["feature"], "value=", x["value"], "contribution=", round(x["contribution"], 4))
    return d

show("idle, zero counters", 0.0, 0.0)
show("idle, small counters (500 B out, 2 KB written in 60 s)", 500.0, 2048.0)
show("idle, larger counters (50 KB out, 200 KB written in 60 s)", 50_000.0, 200_000.0)
