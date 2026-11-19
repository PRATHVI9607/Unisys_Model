"""F6 extension: two more live refusals on k3d-kubeheal, test mode only.

Separate from f6_signed_invalid_requests.py (its four cases are unchanged). Each request is signed inside the
node-local Security Agent container with its Secret-backed containment key; the key never reaches this process.

  stale         a correctly signed freeze request for the real pod whose timestamp is older than the allowed age
                (CONTAIN_REQUEST_TTL_S, default 30 s), sent now. Expected: refused as `expired`, frozen=0.
                This shows a captured valid request cannot be replayed later.
  uid_mismatch  a correctly signed, fresh freeze request that names the real pod but a different (well-formed)
                pod UID. Expected: refused as `pod_uid_mismatch`, frozen=0.

Both are refused by validation before any mode or cgroup write logic. The stale case makes the agent read the
pod's cgroup state back (read-only) to report `expired_but_frozen` if it were frozen; it is not.
Run-owned request and result records are removed in `finally`.
"""
from __future__ import annotations

import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import f6_signed_invalid_requests as base  # noqa: E402  (kubectl, mode and constants of the existing runner)

CASES = ("stale", "uid_mismatch")
DEFAULT_TTL_S = 30.0          # agents/security_agent/containment.py DEFAULT_REQUEST_TTL_S
STALE_FACTOR = 4              # the stale request is 4 times older than the allowed age
MIN_STALE_AGE_MS = 120_000
POD_UID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

REMOTE = r'''import json, os, sys, time
import redis
from agents.common.containment_auth import sign_fields, verify_fields

spec = json.load(sys.stdin)
r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=False,
                         socket_connect_timeout=3, socket_timeout=3)
key = os.environ.get("CONTAIN_HMAC_KEY", "")
if not key:
    raise RuntimeError("containment signing key unavailable")
stream = "kubeheal.contain.req:" + spec["node"]
queued = []
results = {}
output = []
try:
    for case, plan in spec["cases"].items():
        rid = spec["request_ids"][case]
        fields = {
            "request_id": rid,
            "incident_id": "f6x-" + spec["run_id"][:24] + "-" + case.replace("_", "-"),
            "namespace": spec["namespace"], "pod": spec["pod"], "pod_uid": plan["pod_uid"],
            "node": spec["node"], "action": "freeze", "label": "ransomware",
            "requested_by": "executor",
            "timestamp_ms": str(int(time.time() * 1000) + int(plan["timestamp_offset_ms"])),
        }
        signed = sign_fields(fields, key)
        queued.append((case, rid, r.xadd(stream, signed).decode("utf-8")))

    deadline = time.monotonic() + spec["wait_s"]
    while len(results) < len(queued) and time.monotonic() < deadline:
        for case, rid, _msg_id in queued:
            if case in results:
                continue
            raw = r.hgetall("kubeheal:contain:result:" + rid) or {}
            if raw:
                results[case] = {(k.decode() if isinstance(k, bytes) else str(k)):
                                 (v.decode() if isinstance(v, bytes) else str(v)) for k, v in raw.items()}
        if len(results) < len(queued):
            time.sleep(0.1)
    if len(results) != len(queued):
        raise RuntimeError("timed out waiting for signed validation responses")
    for case, _rid, _msg_id in queued:
        row = results[case]
        plan = spec["cases"][case]
        if not verify_fields(row, key):
            raise RuntimeError(case + " response HMAC was invalid")
        if row.get("status") != "refused" or row.get("reason") != plan["expected"] or row.get("frozen") != "0":
            raise RuntimeError(case + " was not refused as expected: " + row.get("status", "") + " " +
                               row.get("reason", "") + " frozen=" + row.get("frozen", ""))
        output.append({"case": case, "request_id": row["request_id"], "status": row["status"],
                       "reason": row["reason"], "frozen": row["frozen"], "response_hmac": "valid",
                       "sent_age_ms": -int(plan["timestamp_offset_ms"])})
finally:
    if queued:
        cleanup = """
        local n = #ARGV - 1
        for i=1,n do
          redis.pcall('XACK', KEYS[1], ARGV[1], ARGV[i + 1])
          redis.call('XDEL', KEYS[1], ARGV[i + 1])
          redis.call('DEL', KEYS[i + 1])
        end
        for i=1,n do
          if #redis.call('XRANGE', KEYS[1], ARGV[i + 1], ARGV[i + 1]) > 0 or
             redis.call('EXISTS', KEYS[i + 1]) ~= 0 then
            return redis.error_reply('run-owned cleanup incomplete')
          end
        end
        return 'clean'
        """
        keys = ["kubeheal:contain:result:" + rid for _case, rid, _msg in queued]
        ids = [msg for _case, _rid, msg in queued]
        cleaned = r.eval(cleanup, 1 + len(keys), stream, *keys, "security-agent", *ids)
        if cleaned.decode("utf-8") != "clean":
            raise RuntimeError("run-owned request/result cleanup failed")
print(json.dumps({"cases": output, "cleanup": "run-owned request/results removed"}, separators=(",", ":")))
'''


def mismatched_uid(real_uid: str) -> str:
    """A well-formed pod UID that is not `real_uid`, so the agent's format check passes and only the match fails."""
    while True:
        candidate = str(uuid.uuid4())
        if candidate != real_uid and POD_UID.fullmatch(candidate):
            return candidate


def stale_age_ms(ttl_s: float) -> int:
    """How old the stale request is: well past the allowed age, never less than MIN_STALE_AGE_MS."""
    return max(MIN_STALE_AGE_MS, int(ttl_s * 1000 * STALE_FACTOR))


def plan_cases(real_uid: str, ttl_s: float) -> dict:
    """The two cases as the container applies them (pure, unit tested). The container adds the offset to its
    own clock, so a clock difference between this host and the cluster cannot turn the fresh case stale."""
    if not POD_UID.fullmatch(real_uid):
        raise ValueError("the real pod UID is not well formed")
    return {
        "stale": {"timestamp_offset_ms": -stale_age_ms(ttl_s), "pod_uid": real_uid, "expected": "expired"},
        "uid_mismatch": {"timestamp_offset_ms": 0, "pod_uid": mismatched_uid(real_uid),
                         "expected": "pod_uid_mismatch"},
    }


def agent_ttl_s() -> float:
    raw = base.kubectl("-n", base.KH_NS, "get", "daemonset", "security-agent", "-o",
                       "jsonpath={range .spec.template.spec.containers[0].env[*]}{.name}={.value}{\"\\n\"}{end}")
    for line in raw.splitlines():
        name, _, value = line.partition("=")
        if name == "CONTAIN_REQUEST_TTL_S" and value:
            return float(value)
    return DEFAULT_TTL_S


def pick_pair() -> tuple:
    victims = json.loads(base.kubectl("-n", base.TARGET_NS, "get", "pods", "-l", "app.kubernetes.io/name=victim-app",
                                      "-o", "json"))
    agents = json.loads(base.kubectl("-n", base.KH_NS, "get", "pods", "-l", "app=security-agent", "-o", "json"))
    for victim in victims.get("items", []):
        node = (victim.get("spec") or {}).get("nodeName")
        if (victim.get("status") or {}).get("phase") != "Running":
            continue
        agent = next((p for p in agents.get("items", []) if (p.get("spec") or {}).get("nodeName") == node
                      and (p.get("status") or {}).get("phase") == "Running"), None)
        if agent:
            return victim, agent
    raise RuntimeError("no running dev victim and node-local Security Agent pair")


def _send(agent: str, payload: dict) -> dict:
    stdout = base.kubectl("-n", base.KH_NS, "exec", "-i", agent, "-c", "agent", "--", "python", "-c", REMOTE,
                          input_text=json.dumps(payload, separators=(",", ":")), timeout=40)
    return json.loads(stdout)


def _filtered_logs(agent: str, since_time: str) -> list:
    raw = base.kubectl("-n", base.KH_NS, "logs", agent, "-c", "agent", "--since-time=" + since_time)
    return [line for line in raw.splitlines() if "containment" in line and "-> refused" in line
            and ("expired" in line or "pod_uid_mismatch" in line)]


def run() -> dict:
    if base.mode() != "test":
        raise RuntimeError("refusing F6 extension unless global mode is test")
    victim, agent = pick_pair()
    meta, spec = victim["metadata"], victim["spec"]
    ttl_s = agent_ttl_s()
    run_id = uuid.uuid4().hex
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    payload = {"run_id": run_id, "namespace": base.TARGET_NS, "pod": meta["name"], "node": spec["nodeName"],
               "cases": plan_cases(meta["uid"], ttl_s),
               "request_ids": {name: uuid.uuid4().hex for name in CASES}, "wait_s": 15}
    if base.mode() != "test":
        raise RuntimeError("mode changed before the F6 extension requests were published")
    try:
        result = _send(agent["metadata"]["name"], payload)
        if sorted(c["case"] for c in result["cases"]) != sorted(CASES):
            raise RuntimeError("incomplete F6 extension result set")
    finally:
        if base.mode() != "test":
            raise RuntimeError("global mode is not test after the F6 extension")
    return {"run_id": run_id, "scripted": True, "mode": "test", "target": f"{base.TARGET_NS}/{meta['name']}",
            "node": spec["nodeName"], "allowed_age_s": ttl_s, "cases": result["cases"],
            "security_agent_log": _filtered_logs(agent["metadata"]["name"], started_at),
            "cleanup": "run-owned Redis messages/results removed"}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
