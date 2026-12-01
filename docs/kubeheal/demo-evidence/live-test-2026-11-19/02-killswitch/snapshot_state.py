"""Read-only snapshot of one namespace's workload state, for before/after diffs (step 2).

    python snapshot_state.py <namespace> <deployment> <out.json>

Context k3d-kubeheal only. Only `kubectl get` is used. The snapshot holds the Deployment spec, replica count,
generation and revision, ReplicaSets, pods (name, ready, restarts, phase, resources), NetworkPolicies, Services,
HPAs and PVC names, plus the field managers that wrote the Deployment. Volatile fields (resourceVersion, uid,
timestamps, managedFields times) are left out so a diff shows real changes only."""
import json
import subprocess
import sys

CTX = "k3d-kubeheal"


def get(*args):
    out = subprocess.run(["kubectl", "--context", CTX, *args, "-o", "json", "--show-managed-fields"],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def items(ns, kind):
    return get("-n", ns, "get", kind)["items"]


def snap(ns, dep):
    d = get("-n", ns, "get", "deployment", dep)
    ann = d["metadata"].get("annotations", {})
    out = {
        "context": CTX,
        "deployment": {
            "name": dep,
            "replicas_spec": d["spec"]["replicas"],
            "replicas_status": {k: d["status"].get(k, 0) for k in ("replicas", "readyReplicas", "availableReplicas")},
            "generation": d["metadata"]["generation"],
            "revision": ann.get("deployment.kubernetes.io/revision"),
            "labels": d["metadata"].get("labels", {}),
            "strategy": d["spec"].get("strategy"),
            "selector": d["spec"]["selector"],
            "template": d["spec"]["template"],
            "field_managers": sorted({(m["manager"], m["operation"]) for m in d["metadata"].get("managedFields", [])}),
        },
        "replicasets": sorted(
            ({"name": r["metadata"]["name"], "replicas": r["spec"]["replicas"],
              "revision": r["metadata"].get("annotations", {}).get("deployment.kubernetes.io/revision")}
             for r in items(ns, "replicasets")), key=lambda x: x["name"]),
        "pods": sorted(
            ({"name": p["metadata"]["name"], "phase": p["status"].get("phase"),
              "ready": all(c.get("ready") for c in p["status"].get("containerStatuses", [])),
              "restarts": sum(c.get("restartCount", 0) for c in p["status"].get("containerStatuses", [])),
              "owner": [o["name"] for o in p["metadata"].get("ownerReferences", [])],
              "resources": [c.get("resources") for c in p["spec"]["containers"]]}
             for p in items(ns, "pods")), key=lambda x: x["name"]),
        "networkpolicies": sorted(
            ({"name": n["metadata"]["name"], "spec": n["spec"]} for n in items(ns, "networkpolicies")),
            key=lambda x: x["name"]),
        "services": sorted(s["metadata"]["name"] for s in items(ns, "services")),
        "hpas": sorted(h["metadata"]["name"] for h in items(ns, "horizontalpodautoscalers")),
        "pvcs": sorted(p["metadata"]["name"] for p in items(ns, "persistentvolumeclaims")),
    }
    return out


def _redact(text):
    """Secret values (for example a literal env value in the Deployment spec) never reach the evidence file."""
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "scripts"))   # repo root / scripts
    from evidence_redact import redact_text
    return redact_text(text)


if __name__ == "__main__":
    ns, dep, path = sys.argv[1:4]
    data = snap(ns, dep)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(_redact(json.dumps(data, indent=2, sort_keys=True, default=list) + "\n"))
    print(f"wrote {path}")
