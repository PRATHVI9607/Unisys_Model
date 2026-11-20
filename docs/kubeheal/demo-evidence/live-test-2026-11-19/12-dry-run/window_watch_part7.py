"""Opens an enforce window and closes it when BOTH owner actions of dry-run part 7 are done (k3d-kubeheal only).

    python window_watch_part7.py <drift_incident_id> <freeze_redis_key> <max_seconds>

Done means: (a) the Executor recorded a result or an escalation for the drift incident, and (b) the freeze key is
gone. It closes the window (mode test, read back) when both hold or after <max_seconds>. It reuses the helpers of
../10-human-heal/window_watch_action.py and ../11-freeze-release/window_watch_key.py (no logic copied). The
independent dead-man must already be running. The admin token is read from its Secret inside the process and never
printed."""
import base64
import importlib.util
import json
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent


def load(rel):
    spec = importlib.util.spec_from_file_location(pathlib.Path(rel).stem, HERE / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


action = load("../10-human-heal/window_watch_action.py")
keywatch = load("../11-freeze-release/window_watch_key.py")


def main():
    incident, key, max_s = sys.argv[1], sys.argv[2], int(sys.argv[3])
    token = base64.b64decode(action.kubectl("-n", "kubeheal", "get", "secret", "kubeheal-dashboard-admin", "-o",
                                            "jsonpath={.data.token}")).decode()
    print(f"WATCH START {action.now()} incident={incident} key={key} max_s={max_s}", flush=True)
    keywatch.set_mode(token, "enforce")
    mode = action.kubectl("-n", "kubeheal", "get", "cm", "kubeheal-mode", "-o", "jsonpath={.data.mode}")
    print(f"WINDOW OPEN mode={mode} {action.now()}", flush=True)
    start, got_action, got_key = time.time(), "", False
    while time.time() - start < max_s:
        if not got_action:
            acts = [r for r in action.stream_has("kubeheal.actions", incident) if str(r.get("action_type", "")).startswith("executed_")]
            escs = action.stream_has("kubeheal.escalations", incident)
            if acts:
                got_action = "result:" + ",".join(f"{r.get('action_type')}={r.get('outcome', '')[:80]}" for r in acts)
                print(f"ACTION DONE {got_action} {action.now()}", flush=True)
            elif escs:
                got_action = "escalation:" + ",".join(r.get("reason", "")[:80] for r in escs)
                print(f"ACTION DONE {got_action} {action.now()}", flush=True)
        if not got_key and not keywatch.key_value(key):
            got_key = True
            print(f"FREEZE KEY GONE {action.now()}", flush=True)
        if got_action and got_key:
            break
        time.sleep(3)
    print(f"WATCH CLOSING action={bool(got_action)} key_gone={got_key} {action.now()}", flush=True)
    keywatch.set_mode(token, "test")
    mode = action.kubectl("-n", "kubeheal", "get", "cm", "kubeheal-mode", "-o", "jsonpath={.data.mode}")
    print(f"WATCH END mode={mode} {action.now()}", flush=True)


if __name__ == "__main__":
    main()
