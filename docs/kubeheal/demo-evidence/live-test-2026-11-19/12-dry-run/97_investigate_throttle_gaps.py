"""Read-only (FINDINGS 34): replay the Executor's exact throttle and p99 queries over time and list where they return no sample.
Uses Prometheus query_range through the API server proxy of k3d-kubeheal. Changes nothing."""
import datetime, json, subprocess, sys, urllib.parse
PROM = "/api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-prometheus:9090/proxy/api/v1"
def get(path):
    r = subprocess.run(["kubectl", "--context", "k3d-kubeheal", "get", "--raw", path], capture_output=True, text=True, timeout=60)
    return json.loads(r.stdout) if r.returncode == 0 else {}
def ts(h, m, s): return datetime.datetime(2026, 11, 20, h, m, s, tzinfo=datetime.timezone.utc).timestamp()
def exec_queries(ns, dep, w):
    sel = f'namespace="{ns}",pod=~"{dep}-.*"'
    return {"throttle": f"sum(rate(container_cpu_cfs_throttled_periods_total{{{sel}}}[{w}]))/clamp_min(sum(rate(container_cpu_cfs_periods_total{{{sel}}}[{w}])),1)*100",
            "p99": f"histogram_quantile(0.99,sum by (le)(rate(http_request_duration_seconds_bucket{{{sel}}}[{w}])))*1000"}
def scan(label, ns, dep, w, start, end, step=5):
    print(f"== {label}: {ns}/{dep}, range [{w}], {start} to {end}")
    for name, q in exec_queries(ns, dep, w).items():
        res = get(PROM + "/query_range?" + urllib.parse.urlencode({"query": q, "start": ts(*start), "end": ts(*end), "step": step})).get("data", {}).get("result", [])
        have = {int(float(t)): v for t, v in (res[0]["values"] if res else [])}
        t0, t1 = int(ts(*start)), int(ts(*end))
        gaps, run = [], None
        for t in range(t0, t1 + 1, step):
            if t not in have or have[t] == "NaN":
                run = (t, t) if run is None else (run[0], t)
            elif run:
                gaps.append(run); run = None
        if run: gaps.append(run)
        fmt = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M:%S")
        print(f"  {name}: {len(have)} of {(t1 - t0) // step + 1} steps have a value; gaps: " + (", ".join(f"{fmt(a)}-{fmt(b)}" for a, b in gaps) or "none"))
scan("part 7 heal (before at 02:09:47, patch 02:09:47, windows 02:10:22, 02:10:53, 02:11:23)", "prod", "victim-app", "30s", (2, 8, 30), (2, 11, 40))
scan("F10 dev scratch (run 02:13:53 to 02:15:42)", "dev", "f10-scripted-dev-7dcb717d", "30s", (2, 13, 40), (2, 15, 50))
scan("F10 prod scratch (same run)", "prod", "f10-scripted-prod-7dcb717d", "30s", (2, 13, 40), (2, 15, 50))
