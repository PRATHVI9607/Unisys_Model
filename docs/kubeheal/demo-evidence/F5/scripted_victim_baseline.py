"""Scripted trigger for the baseline promotion functions on the REAL victim-app of k3d-kubeheal (step 7).

Why scripted: the Health Agent never proposes a promotion or a prod candidate for victim-app while the standing
Security risk is 0.45, above the 0.4 ceiling (live-test FINDINGS 21). The writes below are the real functions the
Health Agent calls (`baseline.store_candidate`, `baseline.record_dry_run`, `baseline.promote_baseline`), run inside
the health-agent pod against the LIVE Deployment spec; only the trigger and the benign/certain assessment are
scripted, and both are labelled `SCRIPTED-F5` in the ledger.

Phases (one per call, each refuses the wrong mode):
  candidate       prod: store a promotion candidate built from the live spec. Needs global mode test.
  dev-dry-run     dev: write the ledger entry for what an automatic promotion would do. Needs global mode test.
  dev-promote     dev: real automatic promotion (golden overwritten after its ledger entry). Needs global mode enforce.
  show            read-only: image and digest of both golden baselines, the candidate, and the live images.

No Kubernetes write at all; Redis and the ledger only. The prod candidate is approved by the OWNER in the dashboard."""
from __future__ import annotations

import json
import subprocess
import sys

CONTEXT = "k3d-kubeheal"
# The trigger is scripted, so the ledger must not claim a plain Health Agent decision (owner condition). The actor,
# reason and evidence are free-form arguments of the real functions; no code change is needed to mark them.
SCRIPTED_ACTOR = "health-agent (scripted trigger via Claude Code, FINDINGS 21)"
TRIGGER_NOTE = ("scripted trigger via Claude Code: the live Health Agent route is blocked for victim-app by its "
                "0.45 Security risk (live-test FINDINGS 21); the write is the real baseline function")
PHASES = ("candidate", "dev-dry-run", "dev-promote", "show")
REMOTE = r'''
import asyncio, json, os, sys
import redis.asyncio as redis
from kubernetes_asyncio import client, config
from agents.common.ledger import ledger_from_env
from agents.health_agent import baseline
from kubeheal.features.health import spec_hash, changed_paths, canonical_spec

def images(spec):
    t=(spec or {}).get("template",{}).get("spec",{})
    return {"containers":[c.get("image") for c in t.get("containers",[])],
            "initContainers":[c.get("image") for c in t.get("initContainers",[])]}

async def main():
    p=json.load(sys.stdin); phase=p["phase"]
    config.load_incluster_config()
    core=client.CoreV1Api(); apps=client.AppsV1Api()
    mode=((await core.read_namespaced_config_map("kubeheal-mode","kubeheal")).data or {}).get("mode")
    r=redis.from_url(os.environ["REDIS_URL"],decode_responses=True)
    ledger=ledger_from_env()
    out={"phase":phase,"mode":mode,"scripted":True}
    try:
        async def live_view(ns):
            dep=await apps.read_namespaced_deployment("victim-app",ns)
            spec=apps.api_client.sanitize_for_serialization(dep.spec)
            return baseline.drift_view(spec)
        if phase=="show":
            for ns in ("dev","prod"):
                held=await baseline.load_baseline_raw(r,ns,"victim-app")
                g=held[1] if held else None
                lv=await live_view(ns)
                cand=await baseline.get_candidate(r,ns,"victim-app")
                out[ns]={"golden_images":images(g["spec"]) if g else None,
                         "golden_digest":baseline.record_digest(g) if g else None,
                         "golden_promotion":(g or {}).get("promotion"),
                         "live_images":images(lv),"golden_matches_live":bool(g) and not baseline.is_drifted(g,lv),
                         "candidate":({"candidate_id":cand["candidate_id"],"changed_fields":cand["changed_fields"],
                                       "status":cand.get("status")} if cand else None)}
        else:
            ns="prod" if phase=="candidate" else "dev"
            need="enforce" if phase=="dev-promote" else "test"
            if mode!=need:
                raise RuntimeError(phase+" needs global mode "+need+", it is "+str(mode))
            held=await baseline.load_baseline_raw(r,ns,"victim-app")
            if held is None: raise RuntimeError("no golden baseline for "+ns+"/victim-app")
            golden_raw,golden=held
            view=await live_view(ns)
            if not baseline.is_drifted(golden,view): raise RuntimeError("nothing to promote: golden equals live")
            h=spec_hash(view)
            fields=changed_paths(canonical_spec(golden["spec"]),canonical_spec(view))
            ev={"label":"benign","risk":0.01,"prediction_set":["benign"],"model_version":"SCRIPTED-F5",
                "event_id":"scripted-f5-victim-"+p["run_id"],"rollout_complete":True,"failure_reasons":[],
                "scripted":True,"trigger":p["trigger_note"]}
            out.update({"target":ns+"/victim-app","changed_fields":fields,"golden_images_before":images(golden["spec"]),
                        "live_images":images(view)})
            if phase=="candidate":
                res=await baseline.store_candidate(r,ledger,ns,"victim-app",new_spec=view,spec_hash=h,golden_raw=golden_raw,
                                                   tier="prod",changed_fields=fields,assessment=ev)
            elif phase=="dev-dry-run":
                res=await baseline.record_dry_run(ledger,ns,"victim-app",new_spec=view,spec_hash=h,golden_raw=golden_raw,
                                                  kind="auto",actor=p["actor"],tier="dev",evidence=ev,
                                                  changed_fields=fields,mode="test",reason=p["trigger_note"])
            else:
                res=await baseline.promote_baseline(r,ledger,ns,"victim-app",new_spec=view,spec_hash=h,golden_raw=golden_raw,
                                                    kind="auto",actor=p["actor"],tier="dev",evidence=ev,
                                                    changed_fields=fields,reason=p["trigger_note"])
            out["result"]={k:v for k,v in res.items() if k in ("status","candidate_id","ledger_key")}
    finally:
        await r.aclose(); await apps.api_client.close(); await core.api_client.close()
    print(json.dumps(out,sort_keys=True,default=str))
asyncio.run(main())
'''


def _kubectl(*args: str, input_text: str | None = None, timeout: int = 90) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", "--context", CONTEXT, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    if phase not in PHASES:
        raise SystemExit("usage: scripted_victim_baseline.py {" + "|".join(PHASES) + "}")
    pod = _kubectl("-n", "kubeheal", "get", "pods", "-l", "app=health-agent", "-o", "jsonpath={.items[0].metadata.name}")
    if pod.returncode or not pod.stdout.strip():
        raise SystemExit("no health-agent pod")
    import uuid
    proc = _kubectl("-n", "kubeheal", "exec", "-i", pod.stdout.strip(), "--", "python", "-c", REMOTE,
                    input_text=json.dumps({"phase": phase, "run_id": uuid.uuid4().hex, "actor": SCRIPTED_ACTOR,
                                           "trigger_note": TRIGGER_NOTE}))
    if proc.returncode:
        raise SystemExit(f"{phase} failed: {proc.stderr[-1500:]}")
    print(proc.stdout.strip().splitlines()[-1])


if __name__ == "__main__":
    main()
