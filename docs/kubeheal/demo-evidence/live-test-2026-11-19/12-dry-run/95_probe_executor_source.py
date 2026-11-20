"""Read-only: call the Executor's own PrometheusMetricSource 20 times from inside the executor pod (k3d-kubeheal only)."""
import asyncio, time, os, logging
logging.basicConfig(level=logging.WARNING)
from agents.executor.metrics_source import PrometheusMetricSource
async def main():
    src = PrometheusMetricSource(os.environ["PROMETHEUS_URL"])
    for ns, dep in (("prod", "victim-app"), ("dev", "victim-app")):
        rows = []
        for _ in range(10):
            t0 = time.time(); r = await src(ns, dep, 30)
            rows.append((None if r["cpu_throttle_percent"] is None else round(r["cpu_throttle_percent"], 1),
                         None if r["http_p99_latency_ms"] is None else round(r["http_p99_latency_ms"], 1), round(time.time() - t0, 2)))
            await asyncio.sleep(1)
        print(ns, dep, "(throttle, p99, seconds):", rows)
asyncio.run(main())
