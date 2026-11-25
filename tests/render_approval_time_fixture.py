"""Render the approval page with in-memory services for the browser regression check."""
import os
import sys
from pathlib import Path

repo = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(repo), str(repo / 'tests')]
os.environ['KUBEHEAL_ADMIN_TOKEN'] = 'fixture-token'
from test_dashboard_seed import Harness, TestClient, app
from test_dashboard_approval_times import seed_with_request_time

harness = Harness()
app.state.services = harness.services()
for incident, timestamp in [('inc-old', '2026-11-25T02:00:01Z'),
                            ('inc-new', '2026-11-25T07:30:05+05:30'),
                            ('inc-tie', '2026-11-25T02:00:05Z'),
                            ('inc-missing', None), ('inc-invalid', 'not-a-time')]:
    seed_with_request_time(harness, incident, timestamp)
response = TestClient(app).get('/approvals')
assert response.status_code == 200
Path(sys.argv[1]).write_text(response.text, encoding='utf-8')
