"""Loopback-only presenter console. Run from the demo checkout with Python."""
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST = '127.0.0.1:18765'
EVIDENCE = {
    'architecture': 'docs/kubeheal/ARCHITECTURE.md',
    'f1': 'docs/kubeheal/demo-evidence/F1/F1_safety_status_2026-11-13.md',
    'f2': 'docs/kubeheal/demo-evidence/live-test-2026-11-19/03-d5-replay/RESULT.md',
    'f3': 'docs/kubeheal/demo-evidence/F3/README.md',
    'f4': 'docs/kubeheal/demo-evidence/F4/README.md',
    'f5': 'docs/kubeheal/demo-evidence/F5/README.md',
    'f6': 'docs/kubeheal/demo-evidence/F6/README.md',
    'f7': 'docs/kubeheal/demo-evidence/F7/README.md',
    'f8': 'docs/kubeheal/demo-evidence/F8/F8_dashboard_walkthrough_2026-11-13.md',
    'f9': 'docs/kubeheal/demo-evidence/F9/README.md',
    'f10': 'docs/kubeheal/demo-evidence/F10/README.md',
    'f11': 'docs/kubeheal/demo-evidence/F11/README.md',
    'f12': 'docs/kubeheal/demo-evidence/F12/U6_offline_rehearsal.md',
    'f13': 'docs/kubeheal/demo-evidence/F13/P11_live_status_2026-11-13.md',
}
lock = threading.Lock()
state = {'status': 'idle', 'step': 'Ready to replay', 'result': None, 'logs': []}
SCENARIOS = {'status', 'drift', 'reset', 'metrics', 'autoscaling', 'f6', 'f7'}


def run_replay():
    global state
    try:
        with lock:
            state['step'] = 'Running synthetic fixture through Security Agent and Fusion; cleanup follows'
        p = subprocess.Popen([sys.executable, '-u', str(Path(__file__).with_name('replay_process.py'))],
                             cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding='utf-8', errors='replace', bufsize=1)
        lines = queue.Queue()
        def read_output():
            for line in p.stdout:
                lines.put(line.rstrip())
            lines.put(None)
        threading.Thread(target=read_output, daemon=True).start()
        event, action = None, None
        cleanup = False
        failure = None
        while True:
            try:
                line = lines.get(timeout=1)
            except queue.Empty:
                continue
            if line is None:
                break
            if line.startswith('MILESTONE: '):
                with lock:
                    state['step'] = line[11:]
                    state['logs'].append(line[11:])
            elif line.startswith('FAILURE: '):
                failure = line[9:]
            if line.startswith('Security event: '):
                event = json.loads(line[len('Security event: '):])
            elif line.startswith('Fusion action: '):
                action = json.loads(line[len('Fusion action: '):])
            elif line.startswith('Cleanup verified:'):
                cleanup = True
        code = p.wait()
        if code or not event or not action or not cleanup:
            reason = failure or 'Runner exited without complete evidence or cleanup confirmation. Inspect cluster state before retrying.'
            with lock:
                state.update(status='failed', step='Replay failed or cleanup was not verified',
                             logs=state['logs'] + [reason, 'Exit code: ' + str(code)])
            return
        target = json.loads(action.get('target', '{}'))
        incident = action.get('incident_id', '')
        outcome = 'No execution result available'
        # An action queued by Fusion is not an Executor result. Read only an actual ledger entry.
        if re.fullmatch(r'inc-[a-z0-9-]+', incident):
            try:
                with urllib.request.urlopen('http://127.0.0.1:8500/api/incidents/' + incident, timeout=4) as res:
                    doc = json.load(res)
                rows = [x for x in doc.get('timeline', []) if x.get('step') == 'executor_result']
                if doc.get('outcome_readable') is True and rows and isinstance(rows[-1].get('payload', {}).get('outcome'), str):
                    outcome = rows[-1]['payload']['outcome']
            except Exception:
                pass
        with lock:
            state.update(status='complete', step='Replay complete; cleanup verified',
                         result={'workload': target.get('namespace', '?') + '/' + target.get('deployment', '?'),
                                 'decision': action.get('action_type', 'unknown'), 'label': event.get('sec_label', 'unknown'),
                                 'outcome': outcome, 'incident_id': incident, 'event_id': event.get('event_id', '')},
                         logs=state['logs'] + ['Synthetic fixture scored by the Security Agent.',
                               'Fusion decision recorded in test mode.', 'Runner verified replay cleanup and test mode.',
                               'Incident: ' + incident, 'Executor ledger outcome: ' + outcome])
    except Exception:
        with lock:
            state.update(status='failed', step='Runner failed or timed out',
                         logs=['The runner could not complete. Check host and cluster state before retrying.'])
    finally:
        with lock:
            state['finished'] = time.monotonic()


def run_action(action):
    try:
        proc = subprocess.Popen([sys.executable, '-u', str(Path(__file__).with_name('action_process.py')), action],
                                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding='utf-8', errors='replace', bufsize=1)
        result = None
        failure = None
        for raw in proc.stdout:
            line = raw.strip()
            with lock:
                if line.startswith('MILESTONE: '):
                    state['step'] = line[11:]
                    state['logs'].append(line[11:])
                elif line.startswith('SAMPLE: '):
                    state.setdefault('replicas', []).append(json.loads(line[8:]))
                elif line.startswith('RESULT: '):
                    result = json.loads(line[8:])
                elif line.startswith('FAILURE: '):
                    failure = line[9:]
        code = proc.wait()
        with lock:
            if code or result is None:
                state.update(status='failed', step=failure or 'Scenario failed; inspect the last step.', result=None)
            else:
                state.update(status='complete', step='Scenario completed', result=result)
    except Exception:
        with lock:
            state.update(status='failed', step='Scenario launcher failed; inspect host diagnostics.', result=None)
    finally:
        with lock:
            state['finished'] = time.monotonic()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, data, content='application/json; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', content)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data if isinstance(data, bytes) else data.encode('utf-8'))

    def valid_host(self):
        return self.headers.get('Host') == HOST

    def do_GET(self):
        if not self.valid_host():
            return self.send(403, 'Forbidden', 'text/plain')
        if self.path == '/':
            return self.send(200, (Path(__file__).with_name('demo_console.html')).read_bytes(), 'text/html; charset=utf-8')
        if self.path == '/theme.css':
            return self.send(200, (ROOT / 'dashboard/static/theme.css').read_bytes(), 'text/css; charset=utf-8')
        if self.path == '/api/status':
            with lock:
                snapshot = dict(state)
                if state.get('started'):
                    snapshot['elapsed'] = round((time.monotonic() if state['status'] == 'running' else state.get('finished', time.monotonic())) - state['started'])
                    if snapshot['elapsed'] > 155 and state['status'] == 'running':
                        snapshot['step'] += ' (taking longer than expected; runner is still active)'
                snapshot.pop('started', None)
                snapshot.pop('finished', None)
                return self.send(200, json.dumps(snapshot))
        if self.path.startswith('/evidence/'):
            key = self.path.removeprefix('/evidence/')
            if key in EVIDENCE:
                try:
                    return self.send(200, (ROOT / EVIDENCE[key]).read_bytes(), 'text/plain; charset=utf-8')
                except OSError:
                    return self.send(404, 'Evidence unavailable', 'text/plain')
        self.send(404, 'Not found', 'text/plain')

    def do_POST(self):
        if not self.valid_host() or self.headers.get('Origin') != 'http://' + HOST:
            return self.send(403, 'Forbidden', 'text/plain')
        action = 'replay' if self.path == '/api/replay' else self.path.removeprefix('/api/actions/') if self.path.startswith('/api/actions/') else ''
        if (action not in SCENARIOS and action != 'replay') or self.headers.get('Content-Type') != 'application/json':
            return self.send(404, 'Not found', 'text/plain')
        with lock:
            if state['status'] == 'running':
                return self.send(200 if state.get('action') == action else 409, json.dumps(state))
            state.update(status='running', action=action, step='Starting scenario preflight', result=None, logs=[], replicas=[], started=time.monotonic())
            state.pop('finished', None)
            threading.Thread(target=run_replay if action == 'replay' else run_action,
                             args=() if action == 'replay' else (action,), daemon=True).start()
            return self.send(202, json.dumps(state))


if __name__ == '__main__':
    print('KubeHeal Demo Console: http://' + HOST, flush=True)
    ThreadingHTTPServer(('127.0.0.1', 18765), Handler).serve_forever()
