"""Closes an enforce window as soon as one incident's action result is recorded (k3d-kubeheal only).

    python window_watch_action.py <incident_id> <max_seconds>

Polls the Redis streams kubeheal.actions and kubeheal.escalations (via `kubectl exec redis-0`, the password is already in
the pod environment) for an entry carrying the incident id whose action_type starts with `executed_` or any escalation
for it, or until <max_seconds> pass. Then it sets the mode back to test through the dashboard kill-switch API (ledgered,
actor-attributed) and reads the ConfigMap back. The independent dead-man (demo/scripts/deadman_test_mode.ps1) stays the
backstop; this script does not replace it. The admin token is read from its Secret inside this process and never printed."""
import base64
import json
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

CTX = "k3d-kubeheal"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def kubectl(*args):
    return subprocess.run(["kubectl", "--context", CTX, *args], capture_output=True, text=True).stdout


def stream_has(stream, incident_id):
    raw = kubectl("-n", "kubeheal", "exec", "redis-0", "--", "redis-cli", "--no-auth-warning", "--raw",
                  "XREVRANGE", stream, "+", "-", "COUNT", "200").splitlines()
    rows, cur = [], {}
    for line in raw:
        if line and line[0].isdigit() and "-" in line and ":" not in line and len(line) < 24 and line.replace("-", "").isdigit():
            if cur:
                rows.append(cur)
            cur = {}
            key = None
            continue
        if key is None:
            key = line
        else:
            cur[key] = line
            key = None
    if cur:
        rows.append(cur)
    return [r for r in rows if r.get("incident_id") == incident_id]


def main():
    incident, max_s = sys.argv[1], int(sys.argv[2])
    start, reason = time.time(), "timeout"
    print(f"WATCH START {now()} incident={incident} max_s={max_s}", flush=True)
    while time.time() - start < max_s:
        acts = [r for r in stream_has("kubeheal.actions", incident) if str(r.get("action_type", "")).startswith("executed_")]
        escs = stream_has("kubeheal.escalations", incident)
        if acts:
            reason = "result:" + ",".join(f"{r.get('action_type')}={r.get('outcome', '')[:80]}" for r in acts)
            break
        if escs:
            reason = "escalation:" + ",".join(r.get("reason", "")[:80] for r in escs)
            break
        time.sleep(3)
    print(f"WATCH CLOSING reason={reason} {now()}", flush=True)
    token = base64.b64decode(kubectl("-n", "kubeheal", "get", "secret", "kubeheal-dashboard-admin", "-o",
                                     "jsonpath={.data.token}")).decode()
    req = urllib.request.Request("http://localhost:8500/api/kill-switch", data=json.dumps({"mode": "test"}).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                                 method="POST")
    try:
        print(urllib.request.urlopen(req, timeout=20).read().decode(), flush=True)
    except Exception as exc:
        print("kill-switch API failed:", type(exc).__name__, flush=True)
    mode = kubectl("-n", "kubeheal", "get", "cm", "kubeheal-mode", "-o", "jsonpath={.data.mode}")
    print(f"WATCH END mode={mode} {now()}", flush=True)


if __name__ == "__main__":
    main()
