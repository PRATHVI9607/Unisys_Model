"""F7 parameterized runner: target is a parameter, D1 is checked on both sides of each edge, original untouched."""
import re
from pathlib import Path

import pytest

from kubeheal.posture import policy_violations

ROOT = Path(__file__).resolve().parents[1]
NEW = ROOT / "docs" / "kubeheal" / "demo-evidence" / "F7" / "scripted_fusion_policy_run_param.py"
OLD = ROOT / "docs" / "kubeheal" / "demo-evidence" / "F7" / "scripted_fusion_policy_run.py"


def _spec(cpu, mem):
    return {"template": {"spec": {"containers": [{"name": "app", "resources": {"requests": {"cpu": cpu, "memory": mem}}}]}}}


def _edges():
    """The EDGES table of the runner, read from its source so the test and the runner cannot drift apart."""
    text = NEW.read_text(encoding="utf-8")
    block = text[text.index("EDGES=["):text.index("d1=[]")]
    return re.findall(r'\("([^"]+)","(cpu|memory)","([^"]+)","([^"]+)",(True|False)\)', block)


def test_runner_covers_both_sides_of_every_edge_and_separates_the_two_conditions():
    edges = _edges()
    assert len(edges) == 8
    labels = " ".join(e[0] for e in edges)
    for needle in ("500m->50m", "500m->51m", "320Mi->32Mi", "320Mi->33Mi",     # owner's four cases
                   "450m->50m", "1000m->100m", "300Mi->32Mi", "1024Mi->102Mi"):  # ratio-only and floor-only
        assert needle in labels


@pytest.mark.parametrize("label,res,was,now,expect", [(*e[:4], e[4] == "True") for e in _edges()])
def test_every_edge_behaves_as_the_runner_expects_under_the_shipped_policy(label, res, was, now, expect):
    base = _spec(was, "320Mi") if res == "cpu" else _spec("500m", was)
    new = _spec(now, "320Mi") if res == "cpu" else _spec("500m", now)
    fired = f"policy:{res}_cut_10x" in policy_violations(base, new)
    assert fired is expect, label


def test_target_is_a_parameter_defaults_to_the_real_dev_victim_and_must_exist():
    src = NEW.read_text(encoding="utf-8")
    assert 'workload=p["workload"]' in src and "f5-scripted-dev-2a87df12" not in src
    assert 'else "victim-app"' in src and "does not exist" in src
    assert 'CONTEXT = "k3d-kubeheal"' in src
    assert 'if mode != "test"' in src and 'raise RuntimeError("F7 requires global test mode")' in src


def test_runner_writes_nothing_to_kubernetes():
    src = NEW.read_text(encoding="utf-8")
    for verb in ("patch_namespaced", "create_namespaced", "delete_namespaced", "replace_namespaced", "kubectl\", \"apply",
                 "kubectl\", \"patch", "kubectl\", \"delete"):
        assert verb not in src


def test_original_runner_is_unchanged_and_still_targets_the_removed_scratch_workload():
    src = OLD.read_text(encoding="utf-8")
    assert 'workload="f5-scripted-dev-2a87df12"' in src and "d1_inclusive_edges" in src
