"""Operator release of stale prod/victim-app baseline blockers (live-test FINDINGS 22 and 23), k3d-kubeheal only.

Runs inside the health-agent pod (Redis and ledger credentials come from its environment and are never printed).

  python operator_release.py plan              read-only: print the state of the 13 contexts and the veto
  python operator_release.py apply <plan.json> re-read, compare with the saved plan, write one ledger entry per
                                               release FIRST, then change Redis with compare-and-set

Exactly two things change, nothing else:
  1. `action_state` of the 13 listed Fusion incident contexts: human_pending or queued -> closed_by_operator
     (their TTL is untouched, HSET does not reset it).
  2. the veto list `kubeheal:baseline-veto:prod:victim-app`: only the hash 3e2a392b... is removed, 75edc64e... stays,
     SET ... KEEPTTL keeps the expiry.
If anything differs from the plan, nothing is written. The ledger entries go under incident id
`baseline.prod.victim-app`, steps `operator_release_fusion_contexts` and `operator_release_veto_hash`."""
import json
import subprocess
import sys

CONTEXT = "k3d-kubeheal"
INCIDENTS = [
    "inc-20261119-142706-1421079d", "inc-20261119-142924-19817373", "inc-20261119-142945-02321c69",
    "inc-20261119-143005-ca984763", "inc-20261119-143026-69290641", "inc-20261119-143047-28a7dec5",
    "inc-20261119-143107-35c9ebab", "inc-20261119-143128-e8473b6d", "inc-20261119-143149-06a8c95c",
    "inc-20261119-143209-4c2b35a2", "inc-20261119-144835-5f636b68", "inc-20261119-151640-b2058ebd",
    "inc-20261119-151729-3958c737",
]
REMOVE_HASH_PREFIX = "3e2a392b4a732a45"
KEEP_HASH_PREFIX = "75edc64ef58716e4"
ACTOR = "operator via Claude Code"
REASON = "live test cleanup, FINDINGS 22/23"
NEW_STATE = "closed_by_operator"

REMOTE = r'''
import asyncio, json, os, sys
import redis.asyncio as redis
from agents.common.ledger import ledger_from_env

SPEC=json.load(sys.stdin)
IDS=SPEC["incidents"]; VETO_KEY="kubeheal:baseline-veto:prod:victim-app"; LEDGER_INCIDENT="baseline.prod.victim-app"
OPEN=("human_pending","queued")
CAS_HSET="""
if redis.call('HGET',KEYS[1],'action_state')==ARGV[1] then redis.call('HSET',KEYS[1],'action_state',ARGV[2]) return 1 end
return 0
"""
CAS_VETO="""
if redis.call('GET',KEYS[1])==ARGV[1] then redis.call('SET',KEYS[1],ARGV[2],'KEEPTTL') return 1 end
return 0
"""

async def read(r):
    ctx={}
    for iid in IDS:
        k="kubeheal:fusion:incident:"+iid
        ctx[iid]={"key":k,"hash":await r.hgetall(k),"ttl_s":await r.ttl(k)}
    return {"contexts":ctx,"veto":{"key":VETO_KEY,"value":await r.get(VETO_KEY),"ttl_s":await r.ttl(VETO_KEY)}}

def open_ctx_ids_for_workload(keys_hashes):
    return sorted(i for i,h in keys_hashes if h.get("namespace")=="prod" and h.get("deployment")=="victim-app" and h.get("action_state") in OPEN)

async def main():
    r=redis.from_url(os.environ["REDIS_URL"],decode_responses=True)
    try:
        now=await read(r)
        if SPEC["mode"]=="plan":
            print(json.dumps(now,sort_keys=True)); return
        plan=SPEC["plan"]
        # 1. nothing may differ from the saved plan (ttl may tick down)
        for iid in IDS:
            if now["contexts"][iid]["hash"]!=plan["contexts"][iid]["hash"]:
                raise RuntimeError("context changed since the plan: "+iid)
            h=now["contexts"][iid]["hash"]
            if not (h.get("namespace")=="prod" and h.get("deployment")=="victim-app" and h.get("action_state") in OPEN):
                raise RuntimeError("context is not an open prod/victim-app context: "+iid)
        if now["veto"]["value"]!=plan["veto"]["value"]:
            raise RuntimeError("veto list changed since the plan")
        hashes=json.loads(now["veto"]["value"])
        gone=[h for h in hashes if h.startswith(SPEC["remove_prefix"])]; kept=[h for h in hashes if not h.startswith(SPEC["remove_prefix"])]
        if len(gone)!=1 or not any(h.startswith(SPEC["keep_prefix"]) for h in kept) or len(kept)!=1:
            raise RuntimeError("veto list does not have the expected shape: "+str([h[:8] for h in hashes]))
        new_veto=json.dumps(kept)
        # 2. other open contexts for the workload that are NOT on the list are reported, never touched
        others=[]
        async for k in r.scan_iter(match="kubeheal:fusion:incident:*"):
            iid=k.rsplit(":",1)[1]
            if iid in IDS: continue
            h=await r.hgetall(k)
            if h.get("namespace")=="prod" and h.get("deployment")=="victim-app" and h.get("action_state") in OPEN:
                others.append(iid)
        # 3. ledger first, one entry per release; a failed write stops everything
        ledger=ledger_from_env()
        ctx_entry={"actor":SPEC["actor"],"reason":SPEC["reason"],"namespace":"prod","deployment":"victim-app",
            "incident_ids":IDS,"field":"action_state","before_after":[
              {"key":now["contexts"][i]["key"],"before":now["contexts"][i]["hash"].get("action_state"),
               "after":SPEC["new_state"],"ttl_s_before":now["contexts"][i]["ttl_s"],"ttl_change":"none (HSET keeps the TTL)"} for i in IDS]}
        veto_entry={"actor":SPEC["actor"],"reason":SPEC["reason"],"namespace":"prod","deployment":"victim-app",
            "key":VETO_KEY,"before":now["veto"]["value"],"after":new_veto,"removed_hash":gone[0],"kept_hashes":kept,
            "ttl_s_before":now["veto"]["ttl_s"],"ttl_change":"none (SET KEEPTTL)"}
        e1=ledger.append(LEDGER_INCIDENT,"operator_release_fusion_contexts",ctx_entry)
        e2=ledger.append(LEDGER_INCIDENT,"operator_release_veto_hash",veto_entry)
        # 4. the edits, compare-and-set
        res={"contexts":{}}
        for i in IDS:
            res["contexts"][i]=await r.eval(CAS_HSET,1,now["contexts"][i]["key"],now["contexts"][i]["hash"]["action_state"],SPEC["new_state"])
        res["veto"]=await r.eval(CAS_VETO,1,VETO_KEY,now["veto"]["value"],new_veto)
        after=await read(r)
        print(json.dumps({"ledger":[e1.key,e2.key],"cas":res,"other_open_contexts_untouched":others,"after":after},sort_keys=True))
    finally:
        await r.aclose()
asyncio.run(main())
'''


def run_remote(spec: dict) -> dict:
    pod = subprocess.run(["kubectl", "--context", CONTEXT, "-n", "kubeheal", "get", "pods", "-l", "app=health-agent",
                          "-o", "jsonpath={.items[0].metadata.name}"], capture_output=True, text=True, check=True).stdout.strip()
    proc = subprocess.run(["kubectl", "--context", CONTEXT, "-n", "kubeheal", "exec", "-i", pod, "--", "python", "-c", REMOTE],
                          input=json.dumps(spec), capture_output=True, text=True, timeout=90)
    if proc.returncode:
        raise SystemExit("remote failed: " + proc.stderr[-1500:])
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    base = {"incidents": INCIDENTS, "remove_prefix": REMOVE_HASH_PREFIX, "keep_prefix": KEEP_HASH_PREFIX,
            "actor": ACTOR, "reason": REASON, "new_state": NEW_STATE}
    if mode == "plan":
        print(json.dumps(run_remote({**base, "mode": "plan"}), sort_keys=True))
    elif mode == "apply" and len(sys.argv) > 2:
        plan = json.load(open(sys.argv[2], encoding="utf-8"))
        print(json.dumps(run_remote({**base, "mode": "apply", "plan": plan}), sort_keys=True))
    else:
        raise SystemExit("usage: operator_release.py plan | apply <plan.json>")


if __name__ == "__main__":
    main()
