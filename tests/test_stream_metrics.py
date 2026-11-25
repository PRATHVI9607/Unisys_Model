import asyncio
import json
from pathlib import Path

from agents.common.metrics import KubeHealMetrics
from agents.common.stream_metrics import measure_group


class RedisGroups:
    def __init__(self, result):
        self.result = result

    async def xinfo_groups(self, stream):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def sample(metrics, name, labels):
    return metrics.registry.get_sample_value(name, labels)


def test_group_measurements_distinguish_zero_lag_unknown_and_failure():
    metrics = KubeHealMetrics()
    labels = {"stream": "events", "group": "fusion"}
    def measure(value):
        asyncio.run(measure_group(RedisGroups(value), metrics, "events", "fusion"))

    measure([{b"name": b"fusion", b"pending": 0, b"lag": 0}])
    assert sample(metrics, "kubeheal_queue_depth", labels) == 0
    assert sample(metrics, "kubeheal_stream_lag", labels) == 0
    measure([{"name": "other", "pending": 1, "lag": 1},
             {"name": "fusion", "pending": 3, "lag": None}])
    assert sample(metrics, "kubeheal_queue_depth", labels) == 3
    assert sample(metrics, "kubeheal_stream_lag", labels) is None
    assert sample(metrics, "kubeheal_stream_measurement_available", {**labels, "measurement": "lag"}) == 0
    measure(ConnectionError("offline"))
    assert sample(metrics, "kubeheal_queue_depth", labels) is None
    assert sample(metrics, "kubeheal_stream_measurement_available", {**labels, "measurement": "pending"}) == 0
    measure([])
    assert sample(metrics, "kubeheal_stream_lag", labels) is None


def test_dashboard_uses_group_measurements_and_rolling_counts():
    dashboard = json.loads(Path("deploy/grafana/kubeheal-overview.json").read_text())
    panels = {panel["id"]: panel for panel in dashboard["panels"]}
    assert "group" in panels[4]["targets"][0]["expr"]
    assert "measurement_available" in panels[4]["targets"][2]["expr"]
    for panel_id in (1, 2, 6):
        assert "5 minutes" in panels[panel_id]["title"]
        assert all("increase(" in target["expr"] for target in panels[panel_id]["targets"])
    assert "unless kubeheal_escalations_total offset 5m" in panels[6]["targets"][1]["expr"]
