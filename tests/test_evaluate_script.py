import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("evaluate_script", Path(__file__).parents[1] / "deploy/scripts/evaluate.py")
ev = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ev)


def test_result_without_an_attack_start_does_not_crash(monkeypatch):
    monkeypatch.setattr(ev, "actions", lambda t0: [])
    monkeypatch.setattr(ev, "kill_of", lambda *a: {"id": 5000})
    assert ev.result(0, "ns", "p", {}) == "killed=y latency_s=n/a"
    assert ev.result(0, "ns", "p", {"op": 1000}) == "killed=y latency_s=4.0"
