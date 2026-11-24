"""Fixed host-side presentation actions, pinned to k3d-kubeheal."""
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MARKER = Path(tempfile.gettempdir()) / 'kubeheal-console-owned-drift.json'
KUBE = ['kubectl', '--context', 'k3d-kubeheal']


def milestone(text):
    print('MILESTONE: ' + text, flush=True)


def kube(*args):
    return subprocess.run(KUBE + list(args), check=True, capture_output=True, text=True, timeout=30).stdout


def test_mode():
    if kube('-n', 'kubeheal', 'get', 'configmap', 'kubeheal-mode', '-o', 'jsonpath={.data.mode}').strip() != 'test':
        raise RuntimeError('Kill switch must be readable and in test mode.')


def victim():
    obj = json.loads(kube('-n', 'prod', 'get', 'deployment', 'victim-app', '-o', 'json'))
    c = obj['spec']['template']['spec']['containers'][0]
    return {'uid': obj['metadata']['uid'], 'request': c['resources']['requests']['cpu'],
            'limit': c['resources']['limits']['cpu']}


def dashboard_json(path):
    with urllib.request.urlopen('http://127.0.0.1:8500' + path, timeout=5) as response:
        return json.load(response)


def invoke(cmd, kind):
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT)
    env['KUBEHEAL_DEMO_PYTHON'] = sys.executable
    p = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, encoding='utf-8', errors='replace', bufsize=1)
    replicas = []
    query_total = None
    facts = None
    json_lines = []
    for raw in p.stdout:
        line = raw.strip()
        if kind == 'f6':
            json_lines.append(line)
        match = re.search(r'current=(\d+)\s+desired=(\d+)', line)
        if match and kind == 'autoscaling':
            replicas.append({'current': int(match.group(1)), 'desired': int(match.group(2))})
            print('SAMPLE: ' + json.dumps(replicas[-1]), flush=True)
            milestone('Autoscaling: current ' + match.group(1) + ', desired ' + match.group(2))
        elif kind == 'metrics' and re.match(r'^\d+/\d+ queries returned data', line):
            query_total = line.split(' (')[0]
            milestone(query_total)
        elif kind == 'drift' and any(s in line for s in ('Priming the victim metrics', 'Waiting for Health Agent cooldown',
                    'Injecting prod/victim-app CPU', 'Latest Fusion action', 'No new Fusion action', 'Resetting victim CPU')):
            milestone(line[:180])
        elif kind == 'autoscaling' and any(s in line for s in ('HPA baseline confirmed', 'HPA during load',
                    'HPA immediately after load', 'NETWORKPOLICY SETTLING', 'READINESS:')):
            milestone(line[:180])
        elif kind == 'f6' and line.startswith('refused '):
            milestone(line[:120])
        elif kind == 'f7' and line.startswith('{'):
            try:
                facts = json.loads(line)
            except ValueError:
                pass
    code = p.wait()
    if kind == 'f6':
        try:
            facts = json.loads('\n'.join(json_lines))
        except ValueError:
            pass
    return code, replicas, query_total, facts


def main(action):
    test_mode()
    milestone('Verified kill switch is test')
    script = str(ROOT / 'demo/scripts/demo.ps1')
    if action == 'status':
        milestone('Running the existing demo status check')
        code, _, _, _ = invoke(['pwsh', '-NoProfile', '-File', script, '-Action', 'status', '-TargetCluster', 'kubeheal'], 'status')
        if code:
            raise RuntimeError('The demo status script failed; check the cluster connection and test mode.')
        current = victim()
        nodes = json.loads(kube('get', 'nodes', '-o', 'json'))
        ready = sum(any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in n.get('status', {}).get('conditions', [])) for n in nodes['items'])
        pods = json.loads(kube('-n', 'kubeheal', 'get', 'pods', '-o', 'json'))['items']
        pod_ready = sum(p.get('status', {}).get('phase') == 'Succeeded' or any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in p.get('status', {}).get('conditions', [])) for p in pods)
        return {'summary': f"Test mode. Nodes ready: {ready}/{len(nodes['items'])}; KubeHeal pods ready or completed: {pod_ready}/{len(pods)}. prod/victim-app CPU: {current['request']}/{current['limit']}."}
    if action == 'drift':
        original = victim()
        if MARKER.exists():
            raise RuntimeError('A previous console drift needs review or reset before another run.')
        if (original['request'], original['limit']) != ('100m', '500m'):
            raise RuntimeError('Drift runner restores 100m/500m; current CPU differs, so no change was made.')
        try:
            known = {row['incident_id'] for row in dashboard_json('/api/incidents')['incidents']}
        except Exception:
            raise RuntimeError('Dashboard incident list is unavailable; refusing drift without an evidence baseline.')
        MARKER.write_text(json.dumps(original), encoding='utf-8')
        milestone('Priming metrics, then applying temporary CPU drift')
        code, _, _, _ = invoke(['pwsh', '-NoProfile', '-File', script, '-Action', 'drift', '-TargetCluster', 'kubeheal'], 'drift')
        now = victim()
        if now == original:
            MARKER.unlink()
        if code or now != original:
            raise RuntimeError('Drift run failed or original CPU was not restored; use the scoped reset after inspection.')
        found = None
        try:
            for row in dashboard_json('/api/incidents')['incidents']:
                incident_id = row.get('incident_id', '')
                if incident_id in known or not re.fullmatch(r'inc-[a-z0-9-]+', incident_id):
                    continue
                incident = dashboard_json('/api/incidents/' + incident_id)
                target = incident.get('target', {})
                decision = incident.get('decision') or {}
                if (target.get('namespace') == 'prod' and target.get('deployment') == 'victim-app'
                        and decision.get('decision') == 'human_patch' and decision.get('dry_run') is True
                        and any('resources.' in field and 'cpu' in field for field in decision.get('patch_fields', []))):
                    found = incident_id
                    break
        except Exception:
            pass
        summary = 'Original CPU restored. '
        summary += ('Test-mode human patch approval pending for the CPU drift: ' + found + '.') if found else 'No matching CPU-drift decision was confirmed.'
        return {'summary': summary, 'incident_id': found}
    if action == 'reset':
        current = victim()
        if not MARKER.exists():
            return {'summary': 'No console-owned drift to reset; workload unchanged.'}
        original = json.loads(MARKER.read_text(encoding='utf-8'))
        if current == original:
            MARKER.unlink()
            return {'summary': 'Original CPU already restored; workload unchanged.'}
        if current['uid'] != original['uid'] or (current['request'], current['limit']) != ('50m', '50m') or (original['request'], original['limit']) != ('100m', '500m'):
            raise RuntimeError('Current workload does not match this console-owned drift; no reset was attempted.')
        milestone('Restoring only the console-owned victim CPU drift')
        code, _, _, _ = invoke(['pwsh', '-NoProfile', '-File', script, '-Action', 'reset', '-TargetCluster', 'kubeheal'], 'reset')
        if code or victim() != original:
            raise RuntimeError('Reset did not verify the original CPU configuration.')
        MARKER.unlink()
        return {'summary': 'Console-owned victim CPU drift reset and original configuration verified.'}
    if action == 'metrics':
        milestone('Generating victim traffic and checking health queries')
        code, _, total, _ = invoke([sys.executable, '-u', str(ROOT / 'demo/scripts/verify_health_queries.py'), '--namespace', 'prod', '--seconds', '30', '--context', 'k3d-kubeheal'], 'metrics')
        if code or not total:
            raise RuntimeError('Health metric verifier did not finish with a query summary.')
        return {'summary': total + '. Traffic included victim disk writes.'}
    if action == 'autoscaling':
        milestone('Waiting for HPA baseline and running bounded scoring load')
        code, replicas, _, _ = invoke(['pwsh', '-NoProfile', '-File', str(ROOT / 'demo/scripts/hpa_load.ps1')], 'autoscaling')
        if code:
            raise RuntimeError('Autoscaling runner failed; see the last displayed step and inspect cluster state.')
        if not replicas:
            raise RuntimeError('Autoscaling runner completed without readable replica samples.')
        return {'summary': f"Autoscaling runner completed. Observed replicas: {', '.join(str(r['current']) for r in replicas)}.", 'replicas': replicas}
    if action == 'f6':
        milestone('Running signed invalid-request validation in test mode')
        code, _, _, facts = invoke([sys.executable, '-u', str(ROOT / 'docs/kubeheal/demo-evidence/F6/f6_signed_invalid_requests.py')], 'f6')
        if code or not isinstance(facts, dict) or len(facts.get('cases', [])) != 4 or not facts.get('protected_label_restored'):
            raise RuntimeError('Validation runner failed; inspect the cluster before retrying.')
        return {'summary': 'Four signed invalid requests were refused; the dev protection label was restored.'}
    if action == 'f7':
        milestone('Testing the multi-label policy gate with scripted inputs')
        code, _, _, facts = invoke([sys.executable, '-u', str(ROOT / 'docs/kubeheal/demo-evidence/F7/scripted_m2_gate_run.py'), 'prod', 'victim-app'], 'f7')
        if code or not isinstance(facts, dict):
            raise RuntimeError('Policy runner failed or returned no result; it may have created an approval to review.')
        multi = facts.get('live_chain', {}).get('decision', {}).get('decision')
        single = facts.get('twin_single_label_prod', {}).get('decision')
        if multi != 'human_patch' or single != 'auto_patch':
            raise RuntimeError('Policy result did not match expected human and automatic decisions; inspect the incident.')
        return {'summary': 'Multi-label: human approval; single-label comparison: automatic patch. A scripted approval remains for an operator.', 'incident_id': facts.get('incident_id')}
    raise RuntimeError('Unknown fixed action.')


if __name__ == '__main__':
    try:
        print('RESULT: ' + json.dumps(main(sys.argv[1])), flush=True)
    except Exception as exc:
        # Report only locally generated, bounded errors; never print kubectl stderr or credentials.
        safe = str(exc) if isinstance(exc, RuntimeError) else 'Command failed; inspect the last step and cluster state.'
        print('FAILURE: ' + safe[:300], flush=True)
        sys.exit(1)
