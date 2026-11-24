import importlib.util
import json
import subprocess
import io
import http.client
import threading
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('demo_console', Path(__file__).with_name('demo_console.py'))
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)


def test_runner_reports_failure_without_leaking_stderr():
    class Failed:
        stdout = io.StringIO('MILESTONE: Checking test mode\nFAILURE: Preflight refused: kill switch is not test.\nsecret-value\n')
        def wait(self): return 1
    with patch.object(console.subprocess, 'Popen', return_value=Failed()):
        console.run_replay()
    assert console.state['status'] == 'failed'
    assert 'kill switch is not test' in console.state['logs'][-2]
    assert 'secret-value' not in json.dumps(console.state)


def test_result_requires_real_executor_record():
    event = {'sec_label': 'ransomware'}
    action = {'target': '{"namespace":"prod","deployment":"victim-app"}',
              'incident_id': 'inc-test', 'action_type': 'auto_contain'}
    output = 'Security event: ' + json.dumps(event) + '\nFusion action: ' + json.dumps(action) + '\nCleanup verified:'
    class Finished:
        stdout = io.StringIO(output)
        def wait(self): return 0
    with patch.object(console.subprocess, 'Popen', return_value=Finished()), patch.object(console.urllib.request, 'urlopen', side_effect=OSError()):
        console.run_replay()
    assert console.state['status'] == 'complete'
    assert console.state['result']['outcome'] == 'No execution result available'
    assert console.state['result']['workload'] == 'prod/victim-app'


def test_evidence_has_only_fixed_repo_paths():
    assert all(not Path(value).is_absolute() and '..' not in Path(value).parts for value in console.EVIDENCE.values())


def test_duplicate_post_recovers_running_state():
    entered = threading.Event()
    release = threading.Event()
    calls = []
    def fake_runner():
        calls.append(1)
        entered.set()
        release.wait(3)
    server = console.ThreadingHTTPServer(('127.0.0.1', 0), console.Handler)
    host = f'127.0.0.1:{server.server_port}'
    def post(path='/api/replay'):
        conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
        conn.request('POST', path, '{}', {'Host': host, 'Origin': 'http://' + host,
                                                   'Content-Type': 'application/json'})
        response = conn.getresponse()
        raw = response.read()
        body = json.loads(raw) if response.status != 404 else None
        conn.close()
        return response.status, body
    console.state.update(status='idle', step='Ready', result=None, logs=[])
    try:
        with patch.object(console, 'HOST', host), patch.object(console, 'run_replay', fake_runner):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            assert post()[0] == 202
            assert entered.wait(2)
            status, body = post()
            assert status == 200 and body['status'] == 'running'
            assert post('/api/actions/drift')[0] == 409
            assert post('/api/actions/unknown')[0] == 404
            assert len(calls) == 1
    finally:
        release.set()
        server.shutdown()
        server.server_close()
