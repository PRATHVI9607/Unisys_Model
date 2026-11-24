import re
import pytest

from test_dashboard_seed import AUTH, INC, client, harness, seed_incident  # noqa: F401

XSS_TAG = "<script>alert(1)</script>"


def test_incident_json_has_scores_attribution_chain_and_timeline(client, harness):
    seed_incident(harness, decision="human_contain", pod="web-abc-1")
    body = client.get(f"/api/incidents/{INC}").json()
    assert body["incident_id"] == INC and body["status"] == "pending"
    assert body["target"] == {"namespace": "staging", "deployment": "web", "pod": "web-abc-1"}
    h, s = body["scores"]["health"], body["scores"]["security"]
    # A legacy incident (it carries CI widths and top_field): they are shown as legacy, never required.
    assert (h["risk"], h["label"], h["legacy"]) == (0.7, "high", {"ci_width": 0.2, "top": "resources.limits.cpu"})
    assert (s["risk"], s["legacy"]) == (0.6, {"ci_width": 0.1, "top": "rename"})
    assert h["prediction_set"]["published"] is False and h["prediction_set"]["certain"] is False
    assert body["scores"]["correlation_score"] == 0.5
    assert body["decision"]["decision"] == "human_contain" and body["decision"]["adjusted_score"] == 0.66
    fields = body["attribution"]["health"]["fields"]
    assert [f["name"] for f in fields] == ["resources.limits.cpu", "replicas"]       # ranked by weight
    assert [f["name"] for f in body["attribution"]["security"]["syscalls"]] == ["rename", "write"]
    assert body["attribution"]["security"]["early_signals"] == {"rename_burst": True}
    assert body["causal_chain"]["steps"] == ["T+0.0s: Config field changed", "DCM: compound"]
    assert [t["step"] for t in body["timeline"]] == ["detection", "scores", "decision", "approval_requested"]
    assert [t["sequence"] for t in body["timeline"]] == [1, 2, 3, 4]


def test_t0_is_never_invented(client, harness):
    seed_incident(harness)
    t0 = client.get(f"/api/incidents/{INC}").json()["causal_chain"]["t0"]
    assert t0 == {"available": False, "t0_ms": None, "source": None}
    html = client.get(f"/incidents/{INC}").text
    assert "Attack onset T0: <span class=\"na\">not available</span>" in html


def test_t0_is_shown_when_a_record_carries_it(client, harness):
    seed_incident(harness, t0_ms=1767225600000)
    t0 = client.get(f"/api/incidents/{INC}").json()["causal_chain"]["t0"]
    assert t0["available"] is True and t0["t0_ms"] == 1767225600000 and t0["source"] == "ledger decision"
    html = client.get(f"/incidents/{INC}").text
    assert "1767225600000 ms since the epoch" in html and "2026-01-01T00:00:00+00:00" in html


def test_t0_from_a_security_event_hash(client, harness):
    seed_incident(harness)
    harness.events[("security", "sev-1")]["t0_ms"] = "1767225600000"
    t0 = client.get(f"/api/incidents/{INC}").json()["causal_chain"]["t0"]
    assert t0["available"] and t0["source"] == "security event"


def test_a_bad_t0_value_is_ignored(client, harness):
    seed_incident(harness, t0_ms="soon")
    assert client.get(f"/api/incidents/{INC}").json()["causal_chain"]["t0"]["available"] is False


def test_page_renders_a_seeded_incident(client, harness):
    seed_incident(harness)
    r = client.get(f"/incidents/{INC}")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    page = r.text
    for expected in (INC, "Health model", "Security model", "CI width", "0.7000", "0.2000", "0.1000",
                     "resources.limits.cpu", "replicas", "rename", "cpu_throttling",
                     "T+0.0s: Config field changed", "Ledger timeline", "approval_requested",
                     'data-action="approve"', 'data-action="reject"'):
        assert expected in page, expected
    assert re.findall(r"<script\b[^>]*>", page) == ['<script src="/static/admin.js">']      # no inline script
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert "unit-test-admin-token" not in page
    assert "<strong>Approval status</strong> — Awaiting patch approval" in page
    assert "<strong>Action outcome</strong> — No execution result recorded" in page


@pytest.mark.parametrize("step, payload, expected", [
    ("dry_run_approved", {"action": "patch"}, "Awaiting patch approval"),
    ("approved", {"action": "patch"}, "Approved"),
    ("rejected", {}, "Rejected"),
])
def test_summary_reuses_approval_status(client, harness, step, payload, expected):
    seed_incident(harness)
    harness.ledger.append(INC, step, payload)
    page = client.get(f"/incidents/{INC}").text
    assert f"<strong>Approval status</strong> — {expected}" in page
    assert "<strong>Action outcome</strong> — No execution result recorded" in page


@pytest.mark.parametrize("value", ["patched", "DRY RUN: would have patch staging/web", "failed: timeout"])
def test_summary_shows_recorded_executor_outcome(client, harness, value):
    seed_incident(harness)
    harness.ledger.append(INC, "executor_result", {"action": "patch", "outcome": value})
    page = client.get(f"/incidents/{INC}").text
    assert f"<strong>Action outcome</strong> — Executor reported: {value}" in page


def test_summary_reports_unreadable_ledger_evidence(client, harness):
    seed_incident(harness)
    harness.ledger.append(INC, "executor_result", {"outcome": "earlier"})
    entry = harness.ledger.append(INC, "executor_result", {"outcome": "patched"})
    harness.ledger.store.objects[entry.key] = b"invalid json"
    page = client.get(f"/incidents/{INC}").text
    assert "<strong>Action outcome</strong> — Outcome unavailable" in page
    assert "<strong>Approval status</strong> — Awaiting patch approval" in page
    assert "Approval status: <strong>pending</strong>" in page
    assert 'data-action="approve"' in page and 'data-action="reject"' in page


def test_unreadable_scores_do_not_hide_approval_or_outcome(client, harness):
    seed_incident(harness)
    harness.ledger.append(INC, "executor_result", {"outcome": "patched"})
    scores_key = next(k for k in harness.ledger.store.objects if k.endswith("-scores.json"))
    harness.ledger.store.objects[scores_key] = b"invalid json"
    page = client.get(f"/incidents/{INC}").text
    assert "<strong>Approval status</strong> — Awaiting patch approval" in page
    assert "Approval status: <strong>pending</strong>" in page
    assert "<strong>Action outcome</strong> — Executor reported: patched" in page
    assert 'data-action="approve"' in page and 'data-action="reject"' in page


def test_unreadable_older_result_does_not_hide_latest_result(client, harness):
    seed_incident(harness)
    old = harness.ledger.append(INC, "executor_result", {"outcome": "earlier"})
    harness.ledger.append(INC, "executor_result", {"outcome": "patched"})
    harness.ledger.store.objects[old.key] = b"invalid json"
    page = client.get(f"/incidents/{INC}").text
    assert "<strong>Approval status</strong> — Awaiting patch approval" in page
    assert "Approval status: <strong>pending</strong>" in page
    assert "<strong>Action outcome</strong> — Executor reported: patched" in page


@pytest.mark.parametrize("step", ["approval_requested", "approved", "rejected"])
def test_unreadable_approval_record_hides_controls(client, harness, step):
    seed_incident(harness)
    if step != "approval_requested":
        harness.ledger.append(INC, step, {})
    key = next(k for k in harness.ledger.store.objects if k.endswith(f"-{step}.json"))
    harness.ledger.store.objects[key] = b"invalid json"
    page = client.get(f"/incidents/{INC}").text
    assert "<strong>Approval status</strong> — Approval status unavailable" in page
    assert "Approval status: <strong>unavailable</strong>" in page
    assert 'data-action="approve"' not in page and 'data-action="reject"' not in page


def test_summary_reports_malformed_executor_outcome(client, harness):
    seed_incident(harness)
    harness.ledger.append(INC, "executor_result", {"action": "patch"})
    assert "<strong>Action outcome</strong> — Outcome unavailable" in client.get(f"/incidents/{INC}").text


def test_summary_when_all_ledger_objects_are_unreadable(client, harness):
    seed_incident(harness)
    for key in list(harness.ledger.store.objects):
        harness.ledger.store.objects[key] = b"invalid json"
    response = client.get(f"/incidents/{INC}")
    assert response.status_code == 200
    assert "<strong>Action outcome</strong> — Outcome unavailable" in response.text


@pytest.mark.parametrize("decision, approval, expected", [
    ("human_contain", True, "Awaiting containment approval"),
    ("unknown", True, "Awaiting approval"),
    ("auto_patch", False, "No approval requested"),
])
def test_summary_other_approval_states(client, harness, decision, approval, expected):
    seed_incident(harness, decision=decision, approval=approval)
    assert f"<strong>Approval status</strong> — {expected}" in client.get(f"/incidents/{INC}").text


def test_summary_uses_latest_result_and_escapes_it(client, harness):
    seed_incident(harness)
    harness.ledger.append(INC, "executor_result", {"outcome": "patched"})
    harness.ledger.append(INC, "executor_result", {"outcome": "<failed>"})
    page = client.get(f"/incidents/{INC}").text
    assert "<strong>Action outcome</strong> — Executor reported: &lt;failed&gt;" in page


def test_page_shows_status_instead_of_buttons_once_decided(client, harness):
    seed_incident(harness)
    client.post(f"/api/approvals/{INC}/reject", headers=AUTH)
    page = client.get(f"/incidents/{INC}").text
    assert "<strong>rejected</strong>" in page and 'data-action="approve"' not in page


def test_missing_events_are_reported_as_not_available(client, harness):
    seed_incident(harness, with_events=False)
    body = client.get(f"/api/incidents/{INC}").json()
    assert body["attribution"]["health"]["available"] is False
    assert body["attribution"]["security"]["available"] is False
    page = client.get(f"/incidents/{INC}").text
    assert page.count('class="na">not available') >= 2
    assert body["scores"]["health"]["risk"] == 0.7        # the ledger scores still show


def test_event_text_is_escaped_everywhere(client, harness):
    nasty = '"><img src=x onerror=alert(2)>'
    seed_incident(harness, INC, rationale=XSS_TAG, chain=[XSS_TAG, nasty], namespace="staging",
                  deployment="web", top_field=nasty,
                  field_weights={nasty: 0.9}, syscall_weights={XSS_TAG: 0.4})
    harness.events[("security", "sev-1")]["early_signals_json"] = '{"%s": true}' % "<b>x</b>"
    pages = [client.get(f"/incidents/{INC}").text, client.get("/approvals").text]
    for page in pages:
        assert XSS_TAG not in page and "<img src=x" not in page and "<b>x</b>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in pages[0]
    assert "&quot;&gt;&lt;img src=x onerror=alert(2)&gt;" in pages[0]
    assert "&lt;b&gt;x&lt;/b&gt;" in pages[0]


def test_incident_id_in_the_path_is_validated_not_rendered(client, harness):
    r = client.get("/incidents/%3Cscript%3E")
    assert r.status_code == 404 and "<script>" not in r.text
    assert client.get("/incidents/inc-unknown").status_code == 404
    assert client.get("/api/incidents/inc-unknown").status_code == 404


def test_approvals_page_lists_pending_incidents_and_kill_switch(client, harness):
    seed_incident(harness)
    seed_incident(harness, "inc-auto", decision="auto_patch", approval=False)
    harness.ledger.append("mode-1", "mode_change", {"from": "test", "to": "enforce", "source": "dashboard",
                                                    "actor": "admin:dashboard-admin"})
    r = client.get("/approvals")
    assert r.status_code == 200
    page = r.text
    assert f'href="/incidents/{INC}"' in page and "no pending approvals" not in page
    assert "Kill switch" in page and "admin:dashboard-admin" in page and 'data-mode="enforce"' in page
    assert 'href="/incidents/inc-auto"' in page                     # incidents list includes decided and non-human ones
    assert 'href="/incidents/mode-1"' not in page                   # mode-change ledger entries are not incidents


def test_incident_list_api_skips_mode_entries(client, harness):
    seed_incident(harness)
    harness.ledger.append("mode-1", "mode_change", {"to": "test"})
    body = client.get("/api/incidents").json()
    assert [i["incident_id"] for i in body["incidents"]] == [INC] and body["incidents"][0]["status"] == "pending"


def test_read_endpoints_are_open_but_services_must_exist(client, harness):
    from dashboard.fastapi_app import app
    app.state.services = None
    assert client.get("/api/approvals").status_code == 503
    assert client.get("/approvals").status_code == 503


def test_existing_dashboard_pages_still_work(client):
    assert client.get("/health").json()["status"] == "healthy"
    root = client.get("/")
    assert root.status_code == 200 and 'href="/approvals"' in root.text
    assert client.get("/static/admin.js").status_code == 200
