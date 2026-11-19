"""F6 extension runner (stale and mismatched-UID requests): case planning, test-mode guard, safety shape.

The planned cases are also fed to the real ContainmentHandler (on the fake host of test_containment_agent) in
mode enforce, the strictest mode: both must be refused with frozen 0 and nothing may be written."""
import importlib.util
import re
import uuid
from pathlib import Path

import pytest

from test_containment_agent import NOW, UID, Scene, req

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs" / "kubeheal" / "demo-evidence" / "F6" / "f6_signed_stale_and_uid_requests.py"
BASE_SCRIPT = ROOT / "docs" / "kubeheal" / "demo-evidence" / "F6" / "f6_signed_invalid_requests.py"
UID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("f6_stale_uid_runner", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_plan_has_a_stale_case_far_past_the_allowed_age_and_a_fresh_uid_mismatch_case(mod):
    plan = mod.plan_cases(UID, 30.0)
    assert set(plan) == {"stale", "uid_mismatch"}
    assert plan["stale"]["expected"] == "expired" and plan["stale"]["pod_uid"] == UID
    assert -plan["stale"]["timestamp_offset_ms"] > 30_000 * 2        # well past the 30 s allowed age
    assert plan["uid_mismatch"]["expected"] == "pod_uid_mismatch"
    assert plan["uid_mismatch"]["timestamp_offset_ms"] == 0            # fresh: only the UID is wrong
    other = plan["uid_mismatch"]["pod_uid"]
    assert other != UID and UID_RE.fullmatch(other)                    # well formed, so only the match fails


def test_stale_age_scales_with_the_agents_ttl_and_has_a_floor(mod):
    assert mod.stale_age_ms(30.0) == 120_000
    assert mod.stale_age_ms(5.0) == 120_000
    assert mod.stale_age_ms(100.0) == 400_000


def test_mismatched_uid_never_returns_the_real_uid(mod, monkeypatch):
    answers = iter([uuid.UUID(UID), uuid.UUID("aaaabbbb-cccc-dddd-eeee-ffff00001111")])
    monkeypatch.setattr(mod.uuid, "uuid4", lambda: next(answers))
    assert mod.mismatched_uid(UID) == "aaaabbbb-cccc-dddd-eeee-ffff00001111"


def test_plan_rejects_a_malformed_real_uid(mod):
    with pytest.raises(ValueError):
        mod.plan_cases("not-a-uid", 30.0)


@pytest.mark.parametrize("case", ["stale", "uid_mismatch"])
def test_planned_cases_are_refused_by_the_real_handler_even_in_enforce_mode(tmp_path, mod, case):
    plan = mod.plan_cases(UID, 30.0)[case]
    s = Scene(tmp_path, mode="enforce")
    pod = req()["pod"]
    result = s.handle(pod=pod, pod_uid=plan["pod_uid"],
                      timestamp_ms=str(int(NOW * 1000) + plan["timestamp_offset_ms"]))
    assert (result["status"], result["reason"], result["frozen"]) == ("refused", plan["expected"], "0")
    assert s.writes == [] and s.freeze_file() == "0"                   # nothing was written, in enforce mode


def test_run_refuses_unless_mode_is_test_and_touches_nothing(mod, monkeypatch):
    monkeypatch.setattr(mod.base, "mode", lambda: "enforce")

    def boom(*_a, **_k):
        raise AssertionError("must not reach the cluster when the mode is not test")
    monkeypatch.setattr(mod, "pick_pair", boom)
    monkeypatch.setattr(mod.base, "kubectl", boom)
    with pytest.raises(RuntimeError, match="unless global mode is test"):
        mod.run()


def _stub_cluster(mod, monkeypatch, modes, sent):
    seq = iter(modes)
    monkeypatch.setattr(mod.base, "mode", lambda: next(seq))
    victim = {"metadata": {"name": "victim-x", "uid": UID}, "spec": {"nodeName": "n1"}}
    agent = {"metadata": {"name": "agent-x"}}
    monkeypatch.setattr(mod, "pick_pair", lambda: (victim, agent))
    monkeypatch.setattr(mod, "agent_ttl_s", lambda: 30.0)
    monkeypatch.setattr(mod, "_filtered_logs", lambda *_a: ["containment ... -> refused expired"])

    def fake_send(agent_name, payload):
        sent.append(payload)
        return {"cases": [{"case": c, "status": "refused", "frozen": "0"} for c in payload["cases"]]}
    monkeypatch.setattr(mod, "_send", fake_send)


def test_run_sends_both_cases_with_the_planned_offsets(mod, monkeypatch):
    sent = []
    _stub_cluster(mod, monkeypatch, ["test", "test", "test"], sent)
    out = mod.run()
    assert [c["case"] for c in out["cases"]] == ["stale", "uid_mismatch"] or \
        sorted(c["case"] for c in out["cases"]) == ["stale", "uid_mismatch"]
    assert len(sent) == 1 and set(sent[0]["cases"]) == {"stale", "uid_mismatch"}
    assert sent[0]["cases"]["stale"]["timestamp_offset_ms"] <= -120_000
    assert out["scripted"] is True and out["mode"] == "test"


def test_run_fails_if_the_mode_leaves_test_during_the_run(mod, monkeypatch):
    _stub_cluster(mod, monkeypatch, ["test", "test", "enforce"], [])
    with pytest.raises(RuntimeError, match="not test after"):
        mod.run()


def test_remote_program_signs_in_the_container_verifies_the_answer_and_cleans_up(mod):
    src = mod.REMOTE
    compile(src, "remote", "exec")                                     # valid Python for the container
    assert "sign_fields(fields, key)" in src and "verify_fields(row, key)" in src
    assert 'row.get("frozen") != "0"' in src and 'row.get("status") != "refused"' in src
    assert "plan[\"expected\"]" in src
    assert "run-owned cleanup incomplete" in src and "finally:" in src
    assert "print(key)" not in src and "CONTAIN_HMAC_KEY" in src
    assert "int(time.time() * 1000) + int(plan[\"timestamp_offset_ms\"])" in src   # the container's own clock


def test_runner_is_context_pinned_and_the_existing_four_case_runner_is_untouched(mod):
    assert mod.base.CONTEXT == "k3d-kubeheal"
    base_source = BASE_SCRIPT.read_text(encoding="utf-8")
    for case in ("bad_namespace", "protected_label", "unknown_action", "missing_field"):
        assert f'"{case}"' in base_source
    assert "uid_mismatch" not in base_source and "stale" not in base_source
