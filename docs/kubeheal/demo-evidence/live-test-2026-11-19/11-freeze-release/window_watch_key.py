"""Opens an enforce window through the dashboard kill-switch API and closes it when one Redis key disappears
(k3d-kubeheal only).

    python window_watch_key.py <redis_key> <max_seconds>

Opens enforce (ledgered, actor-attributed), prints WINDOW OPEN with the UTC time, then polls the key through
`kubectl exec redis-0` (the password is already in the pod environment). It closes the window (mode test, read back)
as soon as the key is gone or after <max_seconds>. The independent dead-man (demo/scripts/deadman_test_mode.ps1) must
already be running; this script does not replace it. The admin token is read from its Secret inside this process and
never printed."""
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


def set_mode(token, mode):
    req = urllib.request.Request("http://localhost:8500/api/kill-switch", data=json.dumps({"mode": mode}).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                                 method="POST")
    try:
        print(urllib.request.urlopen(req, timeout=20).read().decode(), flush=True)
    except Exception as exc:
        print(f"kill-switch API ({mode}) failed:", type(exc).__name__, flush=True)


def key_value(key):
    return kubectl("-n", "kubeheal", "exec", "redis-0", "--", "redis-cli", "--no-auth-warning", "GET", key).strip()


def main():
    key, max_s = sys.argv[1], int(sys.argv[2])
    token = base64.b64decode(kubectl("-n", "kubeheal", "get", "secret", "kubeheal-dashboard-admin", "-o",
                                     "jsonpath={.data.token}")).decode()
    before = key_value(key)
    print(f"WATCH START {now()} key={key} value_before={before!r} max_s={max_s}", flush=True)
    if not before:
        print("key already absent, not opening a window", flush=True)
        return
    set_mode(token, "enforce")
    mode = kubectl("-n", "kubeheal", "get", "cm", "kubeheal-mode", "-o", "jsonpath={.data.mode}")
    print(f"WINDOW OPEN mode={mode} {now()}", flush=True)
    start, reason = time.time(), "timeout"
    while time.time() - start < max_s:
        if not key_value(key):
            reason = "key_gone"
            break
        time.sleep(2)
    print(f"WATCH CLOSING reason={reason} {now()}", flush=True)
    set_mode(token, "test")
    mode = kubectl("-n", "kubeheal", "get", "cm", "kubeheal-mode", "-o", "jsonpath={.data.mode}")
    print(f"WATCH END mode={mode} {now()}", flush=True)


if __name__ == "__main__":
    main()
