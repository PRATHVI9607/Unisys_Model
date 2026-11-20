"""M2 gate isolation: in prod a 0.99 health risk clears the auto-patch threshold, so only the prediction set can
stop an automatic patch. In dev (multiplier 0.7) the same event never reaches the gate."""
import dataclasses
from pathlib import Path

import pytest

from agents.fusion_agent.decision_policy import Decision, DecisionInput, make_decision

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs" / "kubeheal" / "demo-evidence" / "F7" / "scripted_m2_gate_run.py"
FIELD = "/spec/template/spec/containers/0/resources/limits/cpu"


def base_input(tier="prod", pset=("degraded", "benign"), **over):
    kw = dict(health_risk=0.99, health_label="degraded", health_prediction_set=list(pset), sec_risk=0.10,
              namespace_tier=tier, models_ok=True, namespace_protected=False, metric_samples_seen=10_000,
              changed_fields=[FIELD], spec_changed=True, has_baseline=True, mode="test")
    kw.update(over)
    return DecisionInput(**kw)


def test_prod_multi_label_set_is_held_for_a_human_and_the_rationale_names_the_set():
    out = make_decision(base_input())
    assert out.decision == Decision.HUMAN_PATCH
    assert out.adjusted_score == pytest.approx(0.99 * 1.2)
    assert out.adjusted_score >= 0.85                                    # above the auto threshold: only M2 can stop it
    assert "prediction set is not exactly one label" in out.rationale
    assert "['degraded', 'benign']" in out.rationale and "one-label set" in out.rationale


def test_the_twin_with_a_single_label_set_auto_patches():
    out = make_decision(dataclasses.replace(base_input(), health_prediction_set=["degraded"]))
    assert out.decision == Decision.AUTO_PATCH


def test_dev_never_reaches_the_gate_and_is_medium_confidence_either_way():
    for pset in (["degraded", "benign"], ["degraded"]):
        out = make_decision(base_input(tier="dev", pset=pset))
        assert out.decision == Decision.HUMAN_PATCH
        assert out.adjusted_score == pytest.approx(0.99 * 0.7) and out.adjusted_score < 0.85
        assert out.rationale.startswith("Medium confidence") and "prediction set" not in out.rationale


def test_only_the_set_differs_between_the_two_prod_outcomes():
    multi, single = base_input(), base_input(pset=("degraded",))
    diff = {f.name for f in dataclasses.fields(DecisionInput) if getattr(multi, f.name) != getattr(single, f.name)}
    assert diff == {"health_prediction_set"}


def test_runner_is_test_mode_only_targets_an_existing_prod_or_staging_workload_and_writes_nothing_to_kubernetes():
    src = SCRIPT.read_text(encoding="utf-8")
    assert 'CONTEXT = "k3d-kubeheal"' in src
    assert 'raise RuntimeError("F7 M2 requires global test mode")' in src and 'refusing F7 M2 because global mode is not test' in src
    assert 'namespace not in ("prod", "staging")' in src and "does not exist" in src
    assert "fa.make_decision=real" in src                                  # the spy is removed before the controls run
    for verb in ("patch_namespaced", "create_namespaced", "delete_namespaced", "replace_namespaced",
                 "EXEC_STREAM", "xadd"):
        assert verb not in src


def test_a_standing_security_risk_above_the_ceiling_skips_the_m2_gate_which_is_why_the_first_prod_attempt_missed_it():
    """Live victim-app carries a model-scored Security risk of 0.45 (ceiling 0.4): the health-only patch branch, which
    holds the M2 gate, is skipped and the event ends as 'Medium confidence' whatever the prediction set says."""
    for pset in (["degraded", "benign"], ["degraded"]):
        out = make_decision(base_input(pset=pset, sec_risk=0.45))
        assert out.decision == Decision.HUMAN_PATCH and out.rationale.startswith("Medium confidence")
        assert "prediction set" not in out.rationale


def test_runner_pairs_the_event_with_a_scripted_calm_security_response():
    src = SCRIPT.read_text(encoding="utf-8")
    assert '"sec_risk":"0.10"' in src and '"syscall_source":"scripted"' in src and "await a._decide(ns+\":\"+workload,h,s)" in src


def test_incident_id_is_derived_from_the_security_event_when_one_is_supplied():
    src = SCRIPT.read_text(encoding="utf-8")
    assert "inc=derive_incident_id(s)" in src and "inc=derive_incident_id(h)" not in src


def test_remote_script_has_no_undefined_names():
    """Regression: a comment once swallowed the `ctx = ...` line, so the first live run died with NameError."""
    import ast
    import builtins
    source = SCRIPT.read_text(encoding="utf-8")
    remote = ast.literal_eval(next(n.value for n in ast.parse(source).body
                                   if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "REMOTE"))
    tree = ast.parse(remote)
    defined = set(dir(builtins))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            defined.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
            if not isinstance(node, ast.ClassDef):
                defined.update(a.arg for a in node.args.args + node.args.kwonlyargs)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            defined.add(node.id)
        elif isinstance(node, ast.arg):
            defined.add(node.arg)
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    assert used - defined == set()
