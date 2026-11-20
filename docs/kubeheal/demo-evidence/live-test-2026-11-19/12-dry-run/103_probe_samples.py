"""Read-only (FINDINGS 34): for dev/victim-app once a second for N seconds, record how many raw cAdvisor throttle samples sit in the last
30 s, the age of the newest sample, and whether the Executor's exact throttle query returns a value. Prometheus via the API proxy."""
import datetime, json, subprocess, sys, time, urllib.parse
PROM = "/api/v1/namespaces/monitoring/services/monitoring-kube-prometheus-prometheus:9090/proxy/api/v1/query"
def q(expr):
    r = subprocess.run(["kubectl", "--context", "k3d-kubeheal", "get", "--raw", PROM + "?" + urllib.parse.urlencode({"query": expr})], capture_output=True, text=True, timeout=30)
    try: return json.loads(r.stdout)["data"]["result"]
    except Exception: return None
sel = 'namespace="dev",pod=~"victim-app-.*"'
M = f"container_cpu_cfs_throttled_periods_total{{{sel}}}"
exprs = {"count30": f"min(count_over_time({M}[30s]))", "age": f"max(time()-timestamp({M}))",
         "exec": f"sum(rate({M}[30s]))/clamp_min(sum(rate(container_cpu_cfs_periods_total{{{sel}}}[30s])),1)*100",
         "series": f"count({M})"}
rows = []
for i in range(int(sys.argv[1])):
    t = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S"); out = {}
    for k, e in exprs.items():
        r = q(e); out[k] = "none" if not r else "%.1f" % float(r[0]["value"][1])
    rows.append((t, out)); print(t, out, flush=True); time.sleep(1)
none = [t for t, o in rows if o["exec"] == "none"]
print("exec none at", len(none), "of", len(rows), ":", none)
