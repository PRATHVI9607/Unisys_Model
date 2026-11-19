"""Scripted victim-app baseline trigger: each phase refuses the wrong mode, uses the real promotion functions,
touches only victim-app, and writes nothing to Kubernetes."""
import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "docs" / "kubeheal" / "demo-evidence" / "F5" / "scripted_victim_baseline.py"


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("f5_victim_baseline", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_remote_program_compiles_and_names_the_real_functions(mod):
    compile(mod.REMOTE, "remote", "exec")
    for needle in ("baseline.store_candidate", "baseline.record_dry_run", "baseline.promote_baseline",
                   "baseline.load_baseline_raw", "SCRIPTED-F5", "kubeheal.features.health"):
        assert needle in mod.REMOTE


def test_each_phase_refuses_the_wrong_mode(mod):
    src = mod.REMOTE
    assert 'need="enforce" if phase=="dev-promote" else "test"' in src
    assert 'raise RuntimeError(phase+" needs global mode "' in src
    assert mod.PHASES == ("candidate", "dev-dry-run", "dev-promote", "show")


def test_it_only_touches_victim_app_in_dev_and_prod_and_never_writes_to_kubernetes(mod):
    src = mod.REMOTE
    assert src.count('"victim-app"') >= 5 and 'for ns in ("dev","prod")' in src
    assert 'ns="prod" if phase=="candidate" else "dev"' in src
    for verb in ("patch_namespaced", "create_namespaced", "delete_namespaced", "replace_namespaced", "xadd"):
        assert verb not in src
    assert "nothing to promote: golden equals live" in src           # no empty promotion


def test_unknown_phase_is_refused(mod, monkeypatch):
    monkeypatch.setattr(mod.sys, "argv", ["x", "wipe"])
    with pytest.raises(SystemExit):
        mod.main()


def test_the_spec_hash_and_changed_fields_come_from_the_health_agents_own_helpers(mod):
    src = mod.REMOTE
    assert "from kubeheal.features.health import spec_hash, changed_paths, canonical_spec" in src
    assert "h=spec_hash(view)" in src


def test_the_ledger_actor_marks_the_trigger_as_scripted_and_never_claims_a_plain_health_agent_decision(mod):
    assert mod.SCRIPTED_ACTOR != "health-agent" and mod.SCRIPTED_ACTOR.startswith("health-agent (scripted")
    assert "FINDINGS 21" in mod.SCRIPTED_ACTOR and "scripted" in mod.TRIGGER_NOTE
    remote = mod.REMOTE
    assert "baseline.AUTO_ACTOR" not in remote                       # the bare automatic actor is never written
    assert remote.count('actor=p["actor"]') == 2 and remote.count('reason=p["trigger_note"]') == 2
    assert '"scripted":True,"trigger":p["trigger_note"]' in remote
    # the dashboard history shortens text to MAX_ASSESSMENT_TEXT characters; the whole marker must fit
    from dashboard.baseline_routes import MAX_ASSESSMENT_TEXT
    assert len(mod.SCRIPTED_ACTOR) <= MAX_ASSESSMENT_TEXT and len(mod.TRIGGER_NOTE) <= MAX_ASSESSMENT_TEXT
