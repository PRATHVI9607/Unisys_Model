"""Read-only (FINDINGS 34): call the Executor's own PrometheusMetricSource once a second for N seconds from inside its pod,
for several workloads, and print every call whose throttle or p99 is None, plus a per-workload tally."""
import asyncio, time, os, sys, datetime
from agents.executor.metrics_source import PrometheusMetricSource
TARGETS = [("prod", "victim-app"), ("dev", "victim-app"), ("dev", "f10-scripted-dev-7dcb717d")]
async def main(n):
    src = PrometheusMetricSource(os.environ["PROMETHEUS_URL"])
    tally = {t: [0, 0, 0] for t in TARGETS}      # calls, throttle None, p99 None
    for i in range(n):
        for t in TARGETS:
            t0 = time.time(); r = await src(t[0], t[1], 30); dt = time.time() - t0
            tally[t][0] += 1
            if r["cpu_throttle_percent"] is None: tally[t][1] += 1
            if r["http_p99_latency_ms"] is None: tally[t][2] += 1
            if r["cpu_throttle_percent"] is None or dt > 2:
                print(datetime.datetime.utcnow().strftime("%H:%M:%S"), t, "throttle", r["cpu_throttle_percent"], "p99", r["http_p99_latency_ms"], "took", round(dt, 2), flush=True)
        await asyncio.sleep(1)
    for t, (c, a, b) in tally.items(): print("TALLY", t, "calls", c, "throttle None", a, "p99 None", b)
asyncio.run(main(int(sys.argv[1])))
