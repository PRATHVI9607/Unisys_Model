"""Helpers for docs/kubeheal/demo/demo.ps1 (k3d-kubeheal only). Not meant to be run by hand.

The dashboard admin token is read from its Secret inside this process and is never printed. The Secret
that holds the containment signing key is never read. Every kubectl call passes --context k3d-kubeheal.

Subcommands (all print plain lines, exit 0 on success):
  mode                                  print the kill-switch mode
  approvals-snapshot <file>             write the ids of the pending approvals to <file> (JSON list)
  wait-new-approval <file> <ns/dep> <timeout_s>
                                        wait for a pending approval for ns/dep that is not in <file>; print the NEWEST id
                                        (and reject the older new duplicates for the same target with a note)
  reject-new <file> <note>              reject every pending approval that is not in <file> (cleanup of demo items)
  ledger <incident> [text]              print the incident's ledger steps; exit 1 if [text] is given and not found
  held-freezes                          print held snapshot freezes as "<key> <incident>" (exit 0, empty if none)
  window <incident> <freeze_key|none> <max_s>
                                        open an enforce window through the dashboard kill-switch API, close it when the
                                        Executor recorded a result for <incident> AND the freeze key is gone (or after
                                        <max_s>), read the mode back. The independent dead-man must already be running."""
import base64
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

CTX = "k3d-kubeheal"
DASH = "http://localhost:8500"


def now():
    return datetime.now(timezone.utc).strftime("%H:%M:%SZ")


def kubectl(*args, timeout=60):
    return subprocess.run(["kubectl", "--context", CTX, *args], capture_output=True, text=True, timeout=timeout).stdout


def redis(*args):
    return kubectl("-n", "kubeheal", "exec", "redis-0", "--", "redis-cli", "--no-auth-warning", *args)


def mode():
    return kubectl("-n", "kubeheal", "get", "configmap", "kubeheal-mode", "-o", "jsonpath={.data.mode}").strip()


def token():
    raw = kubectl("-n", "kubeheal", "get", "secret", "kubeheal-dashboard-admin", "-o", "jsonpath={.data.token}").strip()
    if not raw:
        raise SystemExit("dashboard admin token not readable (is the dashboard installed?)")
    return base64.b64decode(raw).decode()


def api(method, path, body=None):
    headers = {"Authorization": "Bearer " + token(), "Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(DASH + path, data=data, headers=headers, method=method)
    try:
        return json.loads(urllib.request.urlopen(req, timeout=30).read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"dashboard API {method} {path} failed: HTTP {exc.code}")
    except Exception as exc:
        raise SystemExit(f"dashboard API {method} {path} failed: {type(exc).__name__} (is the dashboard port-forward on 8500 open?)")


def pending():
    return api("GET", "/api/approvals").get("pending", [])


def reject(incident, note):
    api("POST", f"/api/approvals/{incident}/reject", {"note": note})


def cmd_approvals_snapshot(path):
    ids = [p["incident_id"] for p in pending()]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(ids, f)
    print(f"{len(ids)} pending approval(s) recorded as already known")


def cmd_wait_new_approval(path, target, timeout_s):
    known = set(json.load(open(path, encoding="utf-8")))
    ns, dep = target.split("/")
    end = time.time() + int(timeout_s)
    while time.time() < end:
        new = sorted(p["incident_id"] for p in pending()
                     if p["incident_id"] not in known and p.get("namespace") == ns and p.get("deployment") == dep)
        if new:
            for older in new[:-1]:
                reject(older, "demo: duplicate approval for the same held drift (FINDINGS 13), newest kept")
            print(new[-1])
            return
        time.sleep(4)
    raise SystemExit(f"no new approval for {target} within {timeout_s} s")


def cmd_reject_new(path, note):
    known = set(json.load(open(path, encoding="utf-8")))
    n = 0
    for p in pending():
        if p["incident_id"] not in known:
            reject(p["incident_id"], note)
            n += 1
    print(f"{n} demo approval(s) rejected with a note; earlier items left untouched")


def cmd_ledger(incident, text=None):
    tl = api("GET", f"/api/incidents/{incident}").get("timeline", [])
    found = False
    for r in tl:
        p = r.get("payload", {})
        extra = str(p.get("note") or p.get("outcome") or p.get("approved_by") or "")[:160]
        print(f"{r['sequence']:>3} {r['timestamp'][11:19]} {r['step']} {extra}")
        if text and text in json.dumps(r):
            found = True
    if text and not found:
        raise SystemExit(1)


def cmd_held_freezes():
    for key in [k.strip() for k in redis("--scan", "--pattern", "kubeheal:snapfreeze:*").splitlines() if k.strip()]:
        print(key, redis("GET", key).strip())


def stream_has(stream, incident):
    raw = redis("--raw", "XREVRANGE", stream, "+", "-", "COUNT", "200").splitlines()
    rows, cur, key = [], {}, None
    for line in raw:
        if line and line[0].isdigit() and "-" in line and ":" not in line and len(line) < 24 and line.replace("-", "").isdigit():
            if cur:
                rows.append(cur)
            cur, key = {}, None
            continue
        if key is None:
            key = line
        else:
            cur[key] = line
            key = None
    if cur:
        rows.append(cur)
    return [r for r in rows if r.get("incident_id") == incident]


def set_mode(value):
    try:
        print(api("POST", "/api/kill-switch", {"mode": value}), flush=True)
    except SystemExit as exc:
        print(f"kill-switch API ({value}) failed: {exc}", flush=True)


def cmd_window(incident, freeze_key, max_s):
    max_s = int(max_s)
    print(f"WINDOW OPENING {now()} incident={incident} freeze_key={freeze_key} max_s={max_s}", flush=True)
    set_mode("enforce")
    print(f"WINDOW OPEN mode={mode()} {now()}", flush=True)
    start, got_action, got_key = time.time(), "", freeze_key == "none"
    try:
        while time.time() - start < max_s:
            if not got_action:
                acts = [r for r in stream_has("kubeheal.actions", incident) if str(r.get("action_type", "")).startswith("executed_")]
                escs = stream_has("kubeheal.escalations", incident)
                if acts:
                    got_action = ",".join(f"{r.get('action_type')}={r.get('outcome', '')[:90]}" for r in acts)
                elif escs:
                    got_action = "escalation:" + ",".join(r.get("reason", "")[:90] for r in escs)
                if got_action:
                    print(f"ACTION DONE {got_action} {now()}", flush=True)
            if not got_key and not redis("GET", freeze_key).strip():
                got_key = True
                print(f"FREEZE KEY GONE {now()}", flush=True)
            if got_action and got_key:
                break
            time.sleep(3)
    finally:
        print(f"WINDOW CLOSING action_done={bool(got_action)} freeze_done={got_key} {now()}", flush=True)
        set_mode("test")
        print(f"WINDOW END mode={mode()} {now()}", flush=True)


def main():
    cmd, args = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    table = {"mode": lambda: print(mode()), "approvals-snapshot": cmd_approvals_snapshot, "wait-new-approval": cmd_wait_new_approval,
             "reject-new": cmd_reject_new, "ledger": cmd_ledger, "held-freezes": cmd_held_freezes, "window": cmd_window}
    if cmd not in table:
        raise SystemExit("usage: demo_helpers.py <" + "|".join(table) + "> ...")
    table[cmd](*args)


if __name__ == "__main__":
    main()
