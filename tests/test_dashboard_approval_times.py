import json

from test_dashboard_seed import client, harness, seed_incident  # noqa: F401


def seed_with_request_time(harness, incident_id, timestamp):
    seed_incident(harness, incident_id, namespace='prod', deployment='victim-app')
    key = next(k for k in harness.ledger.store.objects
               if k.startswith(f'incidents/{incident_id}/') and k.endswith('-approval_requested.json'))
    record = json.loads(harness.ledger.store.objects[key])
    if timestamp is None:
        record.pop('timestamp')
    else:
        record['timestamp'] = timestamp
    harness.ledger.store.objects[key] = json.dumps(record).encode()


def test_requested_at_comes_from_each_approval_request(client, harness):
    seed_with_request_time(harness, 'inc-old', '2026-11-25T02:00:01Z')
    seed_with_request_time(harness, 'inc-new', '2026-11-25T07:30:05+05:30')
    seed_with_request_time(harness, 'inc-missing', None)
    pending = client.get('/api/approvals').json()['pending']
    by_id = {r['incident_id']: r for r in pending}
    assert by_id['inc-old']['requested_at'] == '2026-11-25T02:00:01Z'
    assert by_id['inc-new']['requested_at'] == '2026-11-25T07:30:05+05:30'
    assert by_id['inc-missing']['requested_at'] is None
    assert all(r['namespace'] == 'prod' and r['deployment'] == 'victim-app' for r in pending)
    html = client.get('/approvals').text
    assert '<th>Incident</th><th>Requested at</th><th>Decision</th>' in html
    assert 'data-requested-at="2026-11-25T02:00:01Z"' in html
    assert 'data-requested-at=""' in html
    assert 'src="/static/event-time.js"' in html
