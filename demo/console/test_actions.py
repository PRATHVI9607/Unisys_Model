import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location('actions', Path(__file__).with_name('action_process.py'))
actions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(actions)


def test_reset_never_changes_unowned_or_mismatched_workload(tmp_path, monkeypatch):
    marker = tmp_path / 'owned.json'
    monkeypatch.setattr(actions, 'MARKER', marker)
    monkeypatch.setattr(actions, 'test_mode', lambda: None)
    current = {'uid': 'u1', 'request': '50m', 'limit': '50m'}
    monkeypatch.setattr(actions, 'victim', lambda: current)
    monkeypatch.setattr(actions, 'invoke', lambda *args: (_ for _ in ()).throw(AssertionError('must not write')))
    assert 'No console-owned drift' in actions.main('reset')['summary']
    marker.write_text(json.dumps({'uid': 'other', 'request': '100m', 'limit': '500m'}))
    try:
        actions.main('reset')
    except RuntimeError as exc:
        assert 'no reset was attempted' in str(exc)
    else:
        raise AssertionError('mismatched UID must be refused')


def test_drift_refuses_nonstandard_start(tmp_path, monkeypatch):
    marker = tmp_path / 'owned.json'
    monkeypatch.setattr(actions, 'MARKER', marker)
    monkeypatch.setattr(actions, 'test_mode', lambda: None)
    monkeypatch.setattr(actions, 'victim', lambda: {'uid': 'u1', 'request': '250m', 'limit': '500m'})
    try:
        actions.main('drift')
    except RuntimeError as exc:
        assert 'no change was made' in str(exc)
    else:
        raise AssertionError('nonstandard configuration must be refused')
    assert not marker.exists()
