"""Read-only: show the canary "before" reading for prod/victim-app and say whether it is real (k3d-kubeheal only).

    PYTHONPATH=. python docs/kubeheal/demo/check_before_reading.py [--namespace prod] [--pod victim-app]

The Executor's drift canary keeps a patch only if no metric that was present before gets worse and at least one
gets strictly lower (agents/executor/drift.py `improved`). A before value of exactly 0.0 for cpu_throttle_percent
makes ANY throttling afterwards count as worse (FINDINGS 28). This script asks Prometheus (through the API server
proxy, the same queries the Health Agent and Executor use) for cpu_throttle_percent and http_p99_latency_ms and
prints READY only when both are real: a series exists and throttle is above 1 percent. Exit code 0 = READY, 1 = not.
It changes nothing in the cluster."""
import argparse
import json
import subprocess
import sys
import urllib.parse

from agents.health_agent.metric_queries import METRIC_SPECS, build_queries

CTX = "k3d-kubeheal"
PROM = "/api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-prometheus:9090/proxy/api/v1/query"
KEYS = ("cpu_throttle_percent", "http_p99_latency_ms")
MIN_THROTTLE = 1.0


def query(expr: str):
    r = subprocess.run(["kubectl", "--context", CTX, "get", "--raw", PROM + "?" + urllib.parse.urlencode({"query": expr})],
                       capture_output=True, text=True, timeout=30)
    if r.returncode:
        return []
    try:
        return [float(x["value"][1]) for x in json.loads(r.stdout)["data"]["result"]]
    except Exception:
        return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--namespace", default="prod")
    ap.add_argument("--pod", default="victim-app")
    a = ap.parse_args()
    queries = build_queries(a.namespace, a.pod)
    agg = {s.column: s.agg for s in METRIC_SPECS}
    values = {}
    for key in KEYS:
        vals = query(queries[key])
        values[key] = (max(vals) if agg[key] == "max" else sum(vals)) if vals else None
        print(f"{key:24s} series={len(vals)} value={values[key]}")
    problems = []
    if values["cpu_throttle_percent"] is None:
        problems.append("no throttle series (no CPU limit, or Prometheus has no samples yet)")
    elif values["cpu_throttle_percent"] <= MIN_THROTTLE:
        problems.append(f"throttle {values['cpu_throttle_percent']:.2f} is not above {MIN_THROTTLE}: the before reading would be about zero")
    if values["http_p99_latency_ms"] is None:
        problems.append("no p99 series (no recent traffic)")
    if problems:
        print("NOT READY: " + "; ".join(problems))
        return 1
    print("READY: the before reading is real (throttle above %.0f percent and a p99 series)" % MIN_THROTTLE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
