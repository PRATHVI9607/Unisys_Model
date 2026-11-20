"""F7 M2 gate isolation on k3d-kubeheal, global test mode only. Separate from the other F7 runners (unchanged).

Why this exists: the first M2 case (dev tier) landed at adjusted risk 0.693, already inside the human band, so it
never reached the M2 prediction-set gate. Here the same kind of event is sent for prod (tier multiplier 1.2), where
a risk of 0.99 adjusts to 1.188, above the auto-patch threshold.

A second blocker was found on the first prod attempt: Fusion pairs the event with the standing Security score of the
workload, and for victim-app that is 0.45, above the 0.4 ceiling for a health-only patch (S-POL-4), so the branch
that holds the M2 gate was skipped. The event is therefore paired with an explicitly SCRIPTED calm, model-scored
Security response (raw risk 0.10), exactly as the Q1 fresh-Security case does. With that, the ONLY thing that can
stop an automatic patch is the prediction set.

  live chain   one scripted health event through Fusion's real `_decide` with prediction set {degraded, benign}.
               Expected: a HUMAN decision whose rationale names the multi-label set. Writes ledger entries and one
               pending approval, nothing to Kubernetes and nothing to the Executor stream.
  twin         the exact DecisionInput Fusion built (captured inside the pod) is run again through the same
               `make_decision` with only the set changed to the single label. Expected: AUTO_PATCH. No side effect.
  dev control  the same input with the dev tier and a single-label set. Expected: still human (medium confidence),
               which is why the first dev case could not isolate the gate.

Inputs, including the calm Security response, are scripted and labelled so. The target must exist (default prod/victim-app)."""
from __future__ import annotations

import json
import subprocess
import sys
import uuid

CONTEXT = "k3d-kubeheal"
REMOTE = r'''
import asyncio, dataclasses, json, os, sys, time
import redis.asyncio as aioredis
from kubernetes_asyncio import client, config
from agents.common.ledger import ledger_from_env
import agents.fusion_agent.agent as fa
from agents.fusion_agent.agent import FusionAgentV4, derive_incident_id

async def main():
    p=json.load(sys.stdin); rid=p["run_id"]; ns=p["namespace"]; workload=p["workload"]
    config.load_incluster_config()
    core=client.CoreV1Api()
    cm=await core.read_namespaced_config_map("kubeheal-mode","kubeheal")
    if (cm.data or {}).get("mode") != "test":
        raise RuntimeError("F7 M2 requires global test mode")
    a=FusionAgentV4(ledger=ledger_from_env())
    a.redis=aioredis.from_url(os.environ["REDIS_URL"],decode_responses=True)
    a.mode.apply_configmap(cm)
    a.mode.apply_namespace(await core.read_namespace("dev")); a.mode.apply_namespace(await core.read_namespace(ns))
    a.mode.ns_readable=True
    captured=[]
    real=fa.make_decision
    def spy(inp):
        captured.append(inp)
        return real(inp)
    fa.make_decision=spy
    now=int(time.time()*1000)
    h={"event_id":"scripted-f7-m2-gate-"+rid,"timestamp_ms":str(now),"namespace":ns,"deployment":workload,
       "namespace_tier":ns,"model_scored":"true","model_version":"SCRIPTED-F7",
       "health_label":"degraded","health_risk":"0.99","health_prediction_set":"[\"degraded\",\"benign\"]",
       "health_uncertain":"false","spec_changed":"true","has_baseline":"true",
       "changed_fields_json":"[\"/spec/template/spec/containers/0/resources/limits/cpu\"]"}
    s={"event_id":"scripted-f7-m2-gate-security-"+rid,"timestamp_ms":str(now),"namespace":ns,"deployment":workload,
       "namespace_tier":ns,"model_scored":"true","model_version":"SCRIPTED-F7","sec_label":"benign",
       "sec_risk":"0.10","sec_prediction_set":"[\"benign\"]","sec_uncertain":"false","syscall_source":"scripted",
       "window_start_ms":str(now-1000),"window_end_ms":str(now),"pod_uid":"scripted-f7-m2-gate-uid-"+rid}
    await a._decide(ns+":"+workload,h,s)
    inc=derive_incident_id(s)   # with a Security event Fusion derives the id from it
    ctx=await a.redis.hgetall(a._ctx_key(inc))
    fa.make_decision=real
    inp=captured[-1]
    def show(o):
        return {"decision":o.decision.value,"adjusted_score":round(o.adjusted_score,4),"rationale":o.rationale}
    multi=real(inp)
    single=real(dataclasses.replace(inp,health_prediction_set=["degraded"]))
    dev_single=real(dataclasses.replace(inp,health_prediction_set=["degraded"],namespace_tier="dev"))
    facts={k:getattr(inp,k) for k in ("health_risk","health_label","health_prediction_set","namespace_tier","models_ok",
           "namespace_protected","circuit_breaker_patches","metric_samples_seen","burn_in_mode","security_fresh","mode",
           "sec_risk","sec_label","sec_prediction_set")}
    result={"run_id":rid,"scripted":True,"mode":"test","target":ns+"/"+workload,"incident_id":inc,
            "live_chain":{"action_state":ctx.get("action_state"),"decision":show(multi)},
            "twin_single_label_prod":show(single),
            "control_single_label_dev":show(dev_single),
            "decision_input_facts":facts}
    await a.redis.aclose(); await a.mode.stop(); await core.api_client.close()
    print(json.dumps(result,sort_keys=True,default=str))
asyncio.run(main())
'''


def _kubectl(*args: str, input_text: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", "--context", CONTEXT, *args], input=input_text, capture_output=True, text=True,
                          timeout=timeout)


def main() -> None:
    namespace = sys.argv[1] if len(sys.argv) > 1 else "prod"
    workload = sys.argv[2] if len(sys.argv) > 2 else "victim-app"
    mode = _kubectl("-n", "kubeheal", "get", "configmap", "kubeheal-mode", "-o", "jsonpath={.data.mode}")
    if mode.returncode or mode.stdout.strip() != "test":
        raise SystemExit("refusing F7 M2 because global mode is not test")
    if namespace not in ("prod", "staging"):
        raise SystemExit("refusing: the M2 gate is only isolated in a tier whose multiplier reaches the auto threshold")
    exists = _kubectl("-n", namespace, "get", "deployment", workload, "-o", "name")
    if exists.returncode:
        raise SystemExit(f"refusing: {namespace}/{workload} does not exist")
    pod = _kubectl("-n", "kubeheal", "get", "pods", "-l", "app=fusion-agent", "-o", "jsonpath={.items[0].metadata.name}")
    if pod.returncode or not pod.stdout.strip():
        raise SystemExit("no fusion-agent pod")
    proc = _kubectl("-n", "kubeheal", "exec", "-i", pod.stdout.strip(), "--", "python", "-c", REMOTE,
                    input_text=json.dumps({"run_id": uuid.uuid4().hex, "namespace": namespace, "workload": workload}))
    if proc.returncode:
        raise SystemExit(f"F7 M2 scripted run failed: {proc.stderr[-1500:]}")
    print(proc.stdout.strip().splitlines()[-1])


if __name__ == "__main__":
    main()
