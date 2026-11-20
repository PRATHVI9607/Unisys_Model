"""Guard the demo preflight and reset scripts (docs/kubeheal/demo).

Every test that runs a script puts fake kubectl, docker, helm and k3d shims first on PATH. The shims only
append their argument line to a log file and print a canned reply, so no test ever touches a real cluster,
Docker daemon or Redis. The scripts are told to use an unusable local URL, so no real port-forward is hit.
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = ROOT / "docs" / "kubeheal" / "demo"
PREFLIGHT = DEMO_DIR / "preflight.ps1"
RESET = DEMO_DIR / "reset_demo.ps1"
DEMO = DEMO_DIR / "demo.ps1"
HELPERS = DEMO_DIR / "demo_helpers.py"
SCRIPTS = [PREFLIGHT, RESET, DEMO]
CTX = "k3d-kubeheal"
DEAD_URL = "http://127.0.0.1:9"      # discard port, nothing listens: keeps tests off any real port-forward

PWSH = shutil.which("pwsh")
needs_pwsh = pytest.mark.skipif(PWSH is None, reason="pwsh (PowerShell 7) is not installed; script tests skipped")

MUTATING = ["delete", "patch", "apply", "create", "label", "annotate", "scale", "replace", "set", "rollout",
            "drain", "cordon", "taint", "eval", "del", "hset"]
POWERSHELL_MUTATORS = ["Remove-Item", "Out-File", "Add-Content", "Clear-Content", "New-Item", "Copy-Item",
                       "Move-Item", "Rename-Item"]

SHIM_PY = r'''
import json, os, sys
tool, args = sys.argv[1], sys.argv[2:]
with open(os.environ["KH_SHIM_LOG"], "a", encoding="utf-8") as f:
    f.write(tool + " " + " ".join(args) + "\n")
scn = json.loads(os.environ.get("KH_SCENARIO") or "{}")
joined = " ".join(args)
def arg_after(flag):
    return args[args.index(flag) + 1] if flag in args else ""
if tool == "kubectl":
    if "secret" in args:
        print(scn.get("secret_b64", ""))                  # empty unless a test supplies a fake token
    elif "redis-cli" in args:
        rest = args[args.index("redis-cli") + 1:]
        up = [a.upper() for a in rest]
        if "PING" in up:
            print("PONG")
        elif "--scan" in rest:
            for k in scn.get("redis_scan", {}).get(rest[rest.index("--pattern") + 1], []):
                print(k)
        elif "XINFO" in up:
            print(scn.get("xinfo", {}).get(rest[-1], ""))
        elif "ZCARD" in up:
            print(scn.get("zcard", {}).get(rest[-1], 0))
        elif "XLEN" in up:
            print(3)
        elif "GET" in up:
            print(scn.get("redis_get", {}).get(rest[-1], ""))
        elif "DEL" in up:
            print(1)
    elif "get" in args and "jsonpath={.data.mode}" in args:
        print(scn.get("mode", "test"))
    elif "exec" in args and "python" in args:
        print(200)
    elif "get" in args and "json" in args:
        res = args[args.index("get") + 1]
        items = scn.get("kube", {}).get(arg_after("-n") + "|" + res, [])
        print(json.dumps({"items": items}))
    elif "delete" in args or "patch" in args:
        print("ok")
elif tool in ("helm", "k3d"):
    if "json" in args:
        print(json.dumps(scn.get(tool, [])))
elif tool == "docker":
    print("shim-docker-0")
'''


def _make_shims(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    shim_py = directory / "shim.py"
    shim_py.write_text(SHIM_PY, encoding="utf-8")
    for tool in ("kubectl", "docker", "helm", "k3d"):
        if os.name == "nt":
            (directory / f"{tool}.cmd").write_text(
                f'@echo off\r\n"{sys.executable}" "{shim_py}" {tool} %*\r\n', encoding="utf-8")
        else:
            path = directory / tool
            path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{shim_py}" {tool} "$@"\n', encoding="utf-8")
            path.chmod(0o755)
    return directory


@pytest.fixture
def shims(tmp_path):
    directory = _make_shims(tmp_path / "shims")
    log = tmp_path / "shim.log"
    env = dict(os.environ)
    env["PATH"] = str(directory) + os.pathsep + env.get("PATH", "")
    env["KH_SHIM_LOG"] = str(log)
    env.pop("KH_SCENARIO", None)
    # The shim must win over any real binary, otherwise the tests could reach a real cluster.
    for tool in ("kubectl", "docker", "helm", "k3d"):
        found = shutil.which(tool, path=env["PATH"])
        assert found and Path(found).parent == directory, f"shim for {tool} is not first on PATH: {found}"
    return {"env": env, "log": log}


def _run(script: Path, shims, *extra, scenario=None):
    env = dict(shims["env"])
    if scenario is not None:
        env["KH_SCENARIO"] = json.dumps(scenario)
    cmd = [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script), *extra]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=240,
                          stdin=subprocess.DEVNULL)


def _log_calls(log: Path):
    """Return the shim calls as (tool, [tokens])."""
    if not log.exists():
        return []
    calls = []
    for line in log.read_text(encoding="utf-8").splitlines():
        if line.strip():
            tool, _, rest = line.partition(" ")
            calls.append((tool, rest.split()))
    return calls


def _assert_context_everywhere(calls):
    for tool, tokens in calls:
        if tool == "kubectl":
            assert tokens[:2] == ["--context", CTX], f"kubectl call without --context {CTX}: {tokens}"
        elif tool == "helm":
            assert tokens[:2] == ["--kube-context", CTX], f"helm call without --kube-context {CTX}: {tokens}"
        assert "hybrid-demo" not in tokens


def _mutating_tokens(calls):
    found = []
    for tool, tokens in calls:
        found += [(tool, t) for t in tokens if t.lower() in MUTATING]
    return found


# ------------------------------------------------------------------ refusal before any external command

@needs_pwsh
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
@pytest.mark.parametrize("context", ["some-other-context", "hybrid-demo", "K3D-KUBEHEAL"])
def test_wrong_context_is_refused_before_any_external_command(script, context, shims):
    result = _run(script, shims, "-Context", context)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "REFUSING" in result.stdout
    assert not shims["log"].exists() or shims["log"].read_text(encoding="utf-8") == "", "an external command ran"


@needs_pwsh
def test_reset_refuses_wrong_context_even_with_apply(shims):
    result = _run(RESET, shims, "-Context", "some-other-context", "-Apply")
    assert result.returncode == 2
    assert "REFUSING" in result.stdout
    assert not shims["log"].exists() or shims["log"].read_text(encoding="utf-8") == ""


# ------------------------------------------------------------------ dry run and read-only behaviour

@needs_pwsh
def test_reset_dry_run_makes_no_mutating_call_and_always_passes_the_context(shims):
    result = _run(RESET, shims, "-DashboardUrl", DEAD_URL)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DRY RUN" in result.stdout
    calls = _log_calls(shims["log"])
    assert calls, "dry run should read cluster state through the shims"
    assert {tool for tool, _ in calls} == {"kubectl"}
    assert _mutating_tokens(calls) == []
    _assert_context_everywhere(calls)


@needs_pwsh
def test_preflight_against_empty_shims_is_not_ready_and_read_only(shims):
    result = _run(PREFLIGHT, shims, "-DashboardUrl", DEAD_URL, "-GrafanaUrl", DEAD_URL)
    assert result.returncode == 1, result.stdout + result.stderr
    last = [line for line in result.stdout.splitlines() if line.strip()][-1]
    assert last.startswith("NOT READY: "), last
    calls = _log_calls(shims["log"])
    assert {tool for tool, _ in calls} <= {"kubectl", "docker", "helm", "k3d"}
    assert _mutating_tokens(calls) == []
    _assert_context_everywhere(calls)
    assert any(tool == "helm" for tool, _ in calls) and any(tool == "k3d" for tool, _ in calls)


# ------------------------------------------------------------------ preflight against a fake healthy cluster

FAKE_TOKEN = "fake-admin-token-for-tests"


class _Handler(BaseHTTPRequestHandler):
    seen_auth = []
    approvals = {"pending": [], "count": 0}

    def do_GET(self):
        if self.path == "/api/approvals":
            type(self).seen_auth.append(self.headers.get("Authorization"))
            body = json.dumps(type(self).approvals).encode()
        else:
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def fake_http():
    handler = type("H", (_Handler,), {"seen_auth": [], "approvals": {"pending": [], "count": 0}})
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield handler, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _pod(ns, name, phase="Running", ready=True):
    return {"metadata": {"namespace": ns, "name": name},
            "status": {"phase": phase, "containerStatuses": [{"ready": ready}]}}


def _xinfo(group, pending=0, lag=0):
    return "\n".join(["name", group, "consumers", "1", "pending", str(pending), "last-delivered-id", "1-0",
                      "entries-read", "58", "lag", str(lag)])


def _healthy():
    pods = [_pod("kubeheal", "kubeheal-inference-aaa"), _pod("kubeheal", "kubeheal-inference-bbb"),
            _pod("kubeheal", "redis-0"), _pod("kubeheal", "scan-job", phase="Succeeded", ready=False)]
    return {
        "k3d": [{"name": "kubeheal", "serversCount": 1, "serversRunning": 1, "agentsCount": 2, "agentsRunning": 2}],
        "helm": [{"name": "kubeheal", "revision": "18", "status": "deployed"}],
        "kube": {"|pods": pods, "kubeheal|pods": pods},
        "xinfo": {"kubeheal.health.events": _xinfo("fusion"), "kubeheal.security.events": _xinfo("fusion"),
                  "kubeheal.actions": _xinfo("fusion"), "kubeheal.exec": _xinfo("executor")},
        "secret_b64": base64.b64encode(FAKE_TOKEN.encode()).decode(),
        "redis_scan": {"kubeheal:cbw:patch:*": ["kubeheal:cbw:patch:dev:victim-app"]},
        "zcard": {"kubeheal:cbw:contain:dev": 1, "kubeheal:cbw:patch:dev:victim-app": 2},
    }


def _preflight(shims, url, scenario):
    return _run(PREFLIGHT, shims, "-DashboardUrl", url, "-GrafanaUrl", url, scenario=scenario)


@needs_pwsh
def test_preflight_healthy_fake_cluster_is_ready_and_never_prints_the_token(shims, fake_http):
    handler, url = fake_http
    result = _preflight(shims, url, _healthy())
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1] == "READY"
    assert "contain/dev 1 of 3" in result.stdout and "patch/dev:victim-app 2 of 10" in result.stdout
    assert "revision 18" in result.stdout
    assert FAKE_TOKEN not in result.stdout + result.stderr
    assert handler.seen_auth == [f"Bearer {FAKE_TOKEN}"]
    calls = _log_calls(shims["log"])
    assert _mutating_tokens(calls) == []
    _assert_context_everywhere(calls)


@needs_pwsh
def test_preflight_derives_k3d_counts_from_nodes_when_counts_are_absent(shims, fake_http):
    _, url = fake_http
    scenario = _healthy()
    scenario["k3d"] = [{"name": "kubeheal", "nodes": [{"role": "server", "State": {"Running": True}},
                                                      {"role": "agent", "State": {"Running": True}}]}]
    result = _preflight(shims, url, scenario)
    assert result.returncode == 0, result.stdout
    assert "running, servers 1/1, agents 1/1" in result.stdout


@needs_pwsh
def test_preflight_warns_about_f3_and_f10_scratch_objects_by_name_or_label(shims, fake_http):
    _, url = fake_http
    scenario = _healthy()
    key = "deployments,services,persistentvolumeclaims"
    scenario["kube"]["staging|" + key] = [{**_obj("f3-dry-1"), "kind": "Deployment"}, {**_obj("plain-app"), "kind": "Deployment"},
                                          {**_obj("data", {"kubeheal.io/f3-run": "x"}), "kind": "PersistentVolumeClaim"}]
    scenario["kube"]["dev|" + key] = [{**_obj("f10-scripted-dev-abc"), "kind": "Deployment"}]
    result = _preflight(shims, url, scenario)
    assert result.returncode == 0, result.stdout
    line = next(ln for ln in result.stdout.splitlines() if "11 No scratch objects" in ln)
    assert line.startswith("[WARN]")
    for expected in ("f3-dry-1", "f10-scripted-dev-abc", "/data"):
        assert expected in line
    assert "plain-app" not in line


@needs_pwsh
def test_preflight_pending_approvals_are_a_warning_not_a_failure(shims, fake_http):
    handler, url = fake_http
    handler.approvals = {"pending": [{"incident_id": "inc-9"}, {"incident_id": "inc-10"}], "count": 2}
    result = _preflight(shims, url, _healthy())
    assert result.returncode == 0, result.stdout
    assert "[WARN] 08 Pending approvals" in result.stdout and "count 2: inc-9, inc-10" in result.stdout
    assert result.stdout.strip().splitlines()[-1] == "READY"
    assert FAKE_TOKEN not in result.stdout


def _break_lag(s):
    s["xinfo"]["kubeheal.actions"] = _xinfo("fusion", lag=5)


def _break_pending(s):
    s["xinfo"]["kubeheal.exec"] = _xinfo("executor", pending=2)


def _break_breaker(s):
    s["zcard"]["kubeheal:cbw:contain:staging"] = 3


def _break_patch_breaker(s):
    s["zcard"]["kubeheal:cbw:patch:dev:victim-app"] = 10


def _break_mode(s):
    s["mode"] = "enforce"


def _break_pod(s):
    s["kube"]["|pods"] = s["kube"]["|pods"] + [_pod("dev", "broken-1", ready=False)]


def _break_wrongtype(s):
    s["zcard"]["kubeheal:cbw:contain:prod"] = "WRONGTYPE Operation against a key holding the wrong kind of value"


def _break_k3d_nodes(s):
    s["k3d"] = [{"name": "kubeheal", "nodes": [{"role": "server", "State": {"Running": True}},
                                               {"role": "agent", "State": {"Running": True}},
                                               {"role": "agent", "State": {"Running": False}}]}]


def _break_k3d_unknown(s):
    s["k3d"] = [{"name": "kubeheal"}]


def _break_helm(s):
    s["helm"][0]["status"] = "failed"


@needs_pwsh
@pytest.mark.parametrize("breaker, expected", [
    (_break_lag, "kubeheal.actions/fusion: lag 5, expected 0"),
    (_break_pending, "kubeheal.exec/executor: pending 2, expected 0"),
    (_break_breaker, "contain/staging: 3 of 3 per hour, limit reached"),
    (_break_patch_breaker, "patch/dev:victim-app: 10 of 10 per hour, limit reached"),
    (_break_mode, "mode = 'enforce', expected test"),
    (_break_pod, "dev/broken-1 (Running, ready 0/1)"),
    (_break_wrongtype, "contain/prod: cannot read (WRONGTYPE"),
    (_break_k3d_nodes, "not fully running: servers 1/1, agents 1/2"),
    (_break_k3d_unknown, "unrecognised k3d JSON"),
    (_break_helm, "status failed, revision 18, expected deployed"),
])
def test_preflight_names_the_exact_problem(breaker, expected, shims, fake_http):
    _, url = fake_http
    scenario = _healthy()
    breaker(scenario)
    result = _preflight(shims, url, scenario)
    assert result.returncode == 1, result.stdout
    last = result.stdout.strip().splitlines()[-1]
    assert last.startswith("NOT READY: ") and expected in last, last


# ------------------------------------------------------------------ plan and apply against a fake cluster

def _obj(name, labels=None, source=None):
    meta = {"name": name}
    if labels:
        meta["labels"] = labels
    out = {"metadata": meta}
    if source:
        out["spec"] = {"source": {"persistentVolumeClaimName": source}}
    return out


SNAP = "volumesnapshots.snapshot.storage.k8s.io"
SCENARIO = {
    "mode": "enforce",
    "kube": {
        "dev|deployments": [_obj("f10-scripted-dev-abc"), _obj("victim-app"),
                            _obj("custom-scratch", {"kubeheal.io/scripted": "F5"}), _obj("keepme")],
        "dev|services": [_obj("f10-scripted-dev-abc"), _obj("victim-app")],
        "prod|deployments": [_obj("victim-app")],
        "prod|persistentvolumeclaims": [_obj("victim-data"), _obj("f3-scratch-d-data")],
        "prod|" + SNAP: [_obj("kubeheal-roll-1", {"kubeheal.io/scripted": "trap"}, source="victim-data"),
                         _obj("kubeheal-roll-2", {"kubeheal/source-pvc": "victim-data"}, source="victim-data"),
                         _obj("kubeheal-roll-x", source="f3-scratch-d-data")],
        "staging|horizontalpodautoscalers": [_obj("f3-hpa")],
        "staging|networkpolicies": [_obj("f3-quarantine-x"), _obj("default-deny")],
    },
    "redis_scan": {
        "kubeheal:baseline:dev:*": ["kubeheal:baseline:dev:f10-scripted-dev-abc", "kubeheal:baseline:dev:custom-scratch",
                                    "kubeheal:baseline:dev:unrelated"],
        "kubeheal:baseline:prod:*": ["kubeheal:baseline:prod:victim-app"],
        "kubeheal:security:score:staging:*": ["kubeheal:security:score:staging:f7-scripted-s1x"],
        "kubeheal:baseline-veto:*": ["kubeheal:baseline-veto:prod:victim-app"],
        "kubeheal:fusion:incident:*": ["kubeheal:fusion:incident:inc-1"],
        "kubeheal:incident-lock:*": ["kubeheal:incident-lock:inc-1"],
        "kubeheal:cbw:*": ["kubeheal:cbw:contain:staging"],
    },
}
EXPECTED_DELETES = {
    ("dev", "deployment", "f10-scripted-dev-abc"), ("dev", "deployment", "custom-scratch"),
    ("dev", "service", "f10-scripted-dev-abc"), ("prod", "pvc", "f3-scratch-d-data"),
    ("staging", "hpa", "f3-hpa"), ("staging", "networkpolicy", "f3-quarantine-x"),
}
EXPECTED_KEY_DELETES = {
    "kubeheal:baseline:dev:f10-scripted-dev-abc", "kubeheal:baseline:dev:custom-scratch",
    "kubeheal:security:score:staging:f7-scripted-s1x",
}


def _kube_deletes(calls):
    out = set()
    for tool, tokens in calls:
        if tool == "kubectl" and "delete" in tokens and "redis-cli" not in tokens:
            i = tokens.index("delete")
            out.add((tokens[tokens.index("-n") + 1], tokens[i + 1].split(".")[0] if tokens[i + 1].startswith("volumesnapshots") else tokens[i + 1], tokens[i + 2]))
    return out


@needs_pwsh
def test_reset_dry_run_plans_only_scratch_objects_and_skips_safety_records(shims):
    result = _run(RESET, shims, "-DashboardUrl", DEAD_URL, scenario=SCENARIO)
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    plans = {line for line in out.splitlines() if line.startswith("PLAN:")}
    assert "PLAN: set kubeheal-mode to test (currently 'enforce')" in plans
    for ns, _, name in EXPECTED_DELETES:
        assert any(f"{ns}/{name}" in p and "delete" in p for p in plans), (ns, name, out)
    for key in EXPECTED_KEY_DELETES:
        assert f"PLAN: delete redis key {key}" in plans
    planned = "\n".join(plans)
    for forbidden in ("victim", "keepme", "default-deny", "unrelated", "kubeheal-roll-1", "kubeheal-roll-2", "kubeheal:cbw"):
        assert forbidden not in planned, forbidden
    assert "SKIP (safety record): Deployment dev/victim-app" in out
    assert "SKIP (safety record): PVC prod/victim-data" in out
    assert "SKIP (safety record): VolumeSnapshot prod/kubeheal-roll-1 (source PVC victim-data)" in out
    assert "SKIP (safety record): redis key kubeheal:baseline:prod:victim-app" in out
    assert "SKIP (safety record): 1 redis key(s) match kubeheal:cbw:*" in out
    assert "SKIP (safety record): 1 redis key(s) match kubeheal:fusion:incident:*" in out
    assert "REPORT: pending approvals unknown" in out          # shim returns no token, so no HTTP call is made
    assert "REPORT: VolumeSnapshot prod/kubeheal-roll-x" in out
    calls = _log_calls(shims["log"])
    assert _mutating_tokens(calls) == []
    _assert_context_everywhere(calls)


@needs_pwsh
def test_reset_apply_deletes_exactly_the_planned_names_and_nothing_protected(shims):
    result = _run(RESET, shims, "-Apply", "-DashboardUrl", DEAD_URL, scenario=SCENARIO)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "APPLY finished, all actions succeeded" in result.stdout
    calls = _log_calls(shims["log"])
    _assert_context_everywhere(calls)
    assert _kube_deletes(calls) == EXPECTED_DELETES
    redis_deletes = set()
    patches = []
    for tool, tokens in calls:
        if "redis-cli" in tokens and "DEL" in tokens:
            redis_deletes.add(tokens[tokens.index("DEL") + 1])
        if tool == "kubectl" and "patch" in tokens:
            patches.append(tokens)
    assert redis_deletes == EXPECTED_KEY_DELETES
    assert len(patches) == 1 and "configmap" in patches[0] and "kubeheal-mode" in patches[0]
    mutating_text = " ".join(" ".join(t) for _, t in calls if "delete" in t or "patch" in t or "DEL" in t)
    for forbidden in ("victim", "keepme", "default-deny", "unrelated", "cbw", "veto", "fusion:incident", "incident-lock", "secret"):
        assert forbidden not in mutating_text, forbidden
    assert not any("-l" in t or "--selector" in t or "--all" in t or "-A" in t for _, t in calls if "delete" in t)


FREEZE_SCENARIO = {**SCENARIO, "redis_scan": {**SCENARIO["redis_scan"],
                   "kubeheal:snapfreeze:staging:*": ["kubeheal:snapfreeze:staging:f3-live-0a-data"]},
                   "redis_get": {"kubeheal:snapfreeze:staging:f3-live-0a-data": "inc-held-1"}}


@needs_pwsh
def test_reset_dry_run_reports_a_held_freeze_as_blocked_and_never_plans_its_deletion(shims):
    result = _run(RESET, shims, "-DashboardUrl", DEAD_URL, scenario=FREEZE_SCENARIO)
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    assert "BLOCKED: snapshot freeze held: kubeheal:snapfreeze:staging:f3-live-0a-data (held by incident inc-held-1)" in out
    assert "-Apply would STOP" in out
    assert not any(line.startswith("PLAN:") and "snapfreeze" in line for line in out.splitlines())
    assert _mutating_tokens(_log_calls(shims["log"])) == []


@needs_pwsh
def test_reset_apply_stops_without_any_change_while_a_freeze_is_held(shims):
    result = _run(RESET, shims, "-Apply", "-DashboardUrl", DEAD_URL, scenario=FREEZE_SCENARIO)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "APPLY REFUSED" in result.stdout
    calls = _log_calls(shims["log"])
    _assert_context_everywhere(calls)
    assert _mutating_tokens(calls) == []                      # no delete, no patch, no DEL at all
    assert not any("snapfreeze" in " ".join(t) and ("DEL" in t or "delete" in t) for _, t in calls)


@needs_pwsh
def test_reset_apply_never_deletes_a_snapfreeze_key_even_when_none_is_held(shims):
    result = _run(RESET, shims, "-Apply", "-DashboardUrl", DEAD_URL, scenario=SCENARIO)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not any("snapfreeze" in " ".join(t) and "DEL" in t for _, t in _log_calls(shims["log"]))


def test_reset_source_has_no_snapfreeze_deletion_path():
    text = RESET.read_text(encoding="utf-8")
    assert "kubeheal:snapfreeze'" not in text                 # not in the deletable prefix list
    assert "|snapfreeze|" not in text                         # not in the apply-time key allow-list


# ------------------------------------------------------------------ static checks

@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_scripts_exist_target_the_demo_cluster_and_avoid_dangerous_strings(script):
    text = script.read_text(encoding="utf-8")
    assert CTX in text
    for banned in ("--all-namespaces delete", "kubectl delete -A", "FLUSH", "ALLOW_PUSH", "git push"):
        assert banned not in text, banned
    assert chr(0x2014) not in text, "em dash"
    assert "hybrid-demo" not in text


def test_kubectl_is_only_invoked_through_one_helper_that_passes_the_context():
    pre = PREFLIGHT.read_text(encoding="utf-8")
    assert pre.count("-Exe 'kubectl'") == 1
    assert "(@('--context', $KubeContext) + $KubeArgs)" in pre
    assert "'--kube-context', $KubeContext" in pre              # helm
    reset = RESET.read_text(encoding="utf-8")
    direct = [ln for ln in reset.splitlines() if re.search(r"&\s+kubectl\s", ln)]
    assert len(direct) == 1 and "--context $KubeContext" in direct[0]


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_refusal_is_the_first_statement_after_param(script):
    text = script.read_text(encoding="utf-8")
    after_param = text[text.index("\n)\n", text.index("param(")) + 3:].lstrip()
    assert after_param.startswith("if ($Context -cne 'k3d-kubeheal')")
    assert "REFUSING: this script only runs against k3d-kubeheal" in text.split("exit 2")[0]


def test_preflight_contains_no_mutating_verb_at_all():
    text = PREFLIGHT.read_text(encoding="utf-8")
    pattern = r"(?i)(?<![A-Za-z0-9_:./])(" + "|".join(MUTATING) + r")(?![A-Za-z0-9_:./])"
    assert re.findall(pattern, text) == []
    for name in POWERSHELL_MUTATORS:
        assert name.lower() not in text.lower(), name
    assert "FLUSH" not in text.upper()


def test_reset_only_deletes_by_exact_name():
    text = RESET.read_text(encoding="utf-8")
    for line in text.splitlines():
        if "'delete'" in line and "Invoke-Kube" in line:
            assert "$p.Name" in line and "$p.Resource" in line and "'-l'" not in line and "--selector" not in line
    assert "--all" not in text.replace("--all-", "")
    assert "'-A'" not in text


# ------------------------------------------------------------------ demo.ps1 (presenter runner)

@needs_pwsh
@pytest.mark.parametrize("part", range(2, 9))
def test_demo_fallback_prints_existing_evidence_and_touches_nothing(part, shims):
    result = _run(DEMO, shims, "-Part", str(part), "-Fallback")
    assert result.returncode == 0, result.stdout + result.stderr
    lines = [ln.strip() for ln in result.stdout.splitlines()]
    final = [ln for ln in lines if ln.startswith(f"PART {part}: use fallback: ")]
    assert len(final) == 1 and lines[-1] == final[0]
    files = [ln for ln in lines if ln.startswith("docs/")]
    assert files and final[0].endswith(files[0])
    for f in files:
        assert (ROOT / f).exists(), f"fallback evidence missing: {f}"
    assert not shims["log"].exists() or shims["log"].read_text(encoding="utf-8") == "", "fallback ran an external command"


@needs_pwsh
@pytest.mark.parametrize("part", range(2, 9))
def test_demo_part_refuses_when_mode_is_not_test_and_changes_nothing(part, shims):
    result = _run(DEMO, shims, "-Part", str(part), scenario={"mode": "enforce"})
    assert result.returncode == 3, result.stdout + result.stderr
    assert "REFUSING" in result.stdout and f"PART {part}: use fallback:" in result.stdout
    calls = _log_calls(shims["log"])
    _assert_context_everywhere(calls)
    assert _mutating_tokens(calls) == []


@needs_pwsh
@pytest.mark.parametrize("part", ["0", "1", "9"])
def test_demo_rejects_parts_outside_2_to_8(part, shims):
    result = _run(DEMO, shims, "-Part", part)
    assert result.returncode == 2 and "usage" in result.stdout
    assert not shims["log"].exists() or shims["log"].read_text(encoding="utf-8") == ""


def test_demo_script_static_safety():
    text = DEMO.read_text(encoding="utf-8")
    direct = [ln for ln in text.splitlines() if re.search(r"&\s+kubectl\s", ln)]
    assert len(direct) == 1 and "--context $KubeContext" in direct[0]
    assert "delete" not in text.lower().replace("deleted", "")
    for banned in ("hybrid-demo", "ALLOW_PUSH", "git push", "--all-namespaces", "FLUSH"):
        assert banned not in text, banned
    assert chr(0x2014) not in text
    # the HMAC Secret is only ever named (-o name), its value is never read
    for ln in text.splitlines():
        if "kubeheal-containment-hmac" in ln:
            assert "'-o', 'name'" in ln, ln
    # enforce windows only in parts 5 and 7: the dead-man is armed before any window and the lock is released in finally blocks
    assert text.count("Start-DeadMan ") >= 2 and "Set-Lock 'RELEASED'" in text
    assert text.index("function Invoke-Part5") < text.index("Start-DeadMan $runDir 300") < text.index("Invoke-Py @($runner, 'window')")
    assert text.index("function Invoke-Part7") < text.index("Start-DeadMan $runDir 420") < text.index("'window', $incident")


def test_demo_helpers_never_print_the_token_or_read_the_hmac_secret():
    text = HELPERS.read_text(encoding="utf-8")
    assert "kubeheal-containment-hmac" not in text
    assert "print(token" not in text and "print(tok" not in text
    assert text.count('"--context", CTX') == 1
    assert chr(0x2014) not in text
