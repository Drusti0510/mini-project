from pathlib import Path

from fastapi.testclient import TestClient

from api import app

DATA = Path(__file__).resolve().parent.parent / "data"
c = TestClient(app)


def test_health():
    assert c.get("/health").json() == {"status": "ok"}


def test_investigate_ok():
    logs = (DATA / "sample_logs" / "report_scenario.log").read_text()
    r = c.post("/investigate", json={"logs": logs})
    assert r.status_code == 200
    assert r.json()["log_analysis"]["total_entries"] == 179


def test_path_string_is_not_read_as_file():
    r = c.post("/investigate", json={"logs": str(DATA / "commits.json")})
    assert r.status_code == 200
    assert r.json()["log_analysis"]["total_entries"] == 0


def test_bad_commit_is_422():
    r = c.post("/investigate", json={"logs": "x", "commits": [{"sha": "x"}]})
    assert r.status_code == 422


def test_web_ui_and_presets():
    home = c.get("/")
    assert home.status_code == 200
    assert "Incident Root Cause Analysis" in home.text

    preset = c.get("/presets/report")
    assert preset.status_code == 200
    body = preset.json()
    assert "logs" in body and len(body["commits"]) == 3


def test_live_symptoms_and_builtin_history():
    r = c.post("/investigate", json={
        "logs": "",
        "symptoms": "QueuePool limit reached, connection timed out on payment-service",
        "service": "payment-service",
        "use_builtin_history": True,
    })
    assert r.status_code == 200
    data = r.json()
    assert data["hypotheses"][0]["category"] == "db_connection_pool_exhaustion"
    assert data["similar_incidents"][0]["id"] == "INC-2041"


def test_bad_repo_path_is_422():
    r = c.post("/investigate", json={"logs": "", "symptoms": "timeout", "repo_path": "Z:/nonexistent/repo"})
    assert r.status_code == 422


def test_auth_roles_and_audit():
    # Viewer cannot execute mutating action
    viewer = TestClient(app)
    r_bob = viewer.post("/auth/login", json={"username": "bob", "password": "bob123"})
    assert r_bob.status_code == 200
    assert viewer.get("/auth/me").json()["user"]["role"] == "viewer"

    r_denied = viewer.post("/actions/execute", json={
        "action_key": "restart_service",
        "confidence": 0.85,
        "service": "auth-test-svc",
        "dry_run_reviewed": True,
    })
    assert r_denied.status_code == 403

    # Approver can execute mutating action with server-derived approver
    approver = TestClient(app)
    r_alice = approver.post("/auth/login", json={"username": "alice", "password": "alice123"})
    assert r_alice.status_code == 200
    r_ok = approver.post("/actions/execute", json={
        "action_key": "restart_service",
        "confidence": 0.85,
        "service": "auth-test-svc",
        "dry_run_reviewed": True,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["audit"]["actor"] == "alice"

    audit = approver.get("/audit").json()["entries"]
    assert any(e["actor"] == "alice" and e["service"] == "auth-test-svc" for e in audit)

    # Cooldown recorded on /actions/execute is reflected by /investigate
    r_cd = approver.post("/investigate", json={
        "logs": "2026-10-09T11:58:24Z ERROR auth-test-svc: Database connection pool exhausted",
        "service": "auth-test-svc",
        "dry_run_reviewed": True,
    })
    assert r_cd.status_code == 200
    restart = next(a for a in r_cd.json()["hypotheses"][0]["actions"] if a["key"] == "restart_service")
    assert restart["status"] == "blocked"
    assert any(reason.startswith("cooldown:") for reason in restart["reasons"])

    # Logout clears session
    approver.post("/auth/logout")
    assert approver.get("/auth/me").json()["authenticated"] is False


def test_signup_and_bad_login():
    client = TestClient(app)
    assert client.post("/auth/login", json={"username": "alice", "password": "wrong"}).status_code == 401
    r_up = client.post("/auth/signup", json={"username": "charlie", "password": "secret", "role": "approver"})
    assert r_up.status_code == 200
    assert "token" not in r_up.json()
    assert client.get("/auth/me").json()["user"]["username"] == "charlie"


def test_incident_window_environment_release_and_unreliable_logs():
    # Valid window + timezone + environment + release + metrics
    logs = "\n".join([
        "2026-10-09T10:00:00Z ERROR svc: No space left on device",
        *[f"2026-10-09T11:58:{i:02d}Z ERROR svc: QueuePool limit reached" for i in range(5)],
    ])
    r = c.post("/investigate", json={
        "logs": logs,
        "environment": "staging",
        "incident_start": "2026-10-09T17:15:00",
        "incident_end": "2026-10-09T17:45:00",
        "timezone": "Asia/Kolkata",
        "release_version": "v2.4.1",
        "deployed_at": "2026-10-09T17:10:00",
        "metrics_summary": "pool 95%",
        "incident": {"affected_users": 50, "service_status": "partially_unavailable"},
    })
    assert r.status_code == 200
    data = r.json()
    assert data["environment"] == "staging"
    assert data["incident_report"]["environment"] == "staging"
    assert data["incident_window"]["entries_before_filter"] == 6
    assert data["incident_window"]["entries_after_filter"] == 5
    assert data["release"]["version"] == "v2.4.1"
    assert data["release"]["deployed_before_onset"] is True
    assert data["metrics_summary"] == "pool 95%"
    assert data["ingest_report"]["reliable"] is True
    assert len(data["timeline"]["buckets"]) >= 1
    assert sum(b["error"] for b in data["timeline"]["buckets"]) == 5
    assert data["timeline"]["deployed_at"] is not None

    # Commit metadata & patch preview in code_changes
    preset = c.get("/presets/report").json()
    r_preset = c.post("/investigate", json={
        "logs": preset["logs"],
        "commits": preset["commits"],
        "past_incidents": preset["past_incidents"],
        "incident": preset["incident"],
    })
    assert r_preset.status_code == 200
    changes = r_preset.json()["code_changes"]
    assert changes and isinstance(changes[0]["files"], list)
    assert "patch_preview" in changes[0]

    # End time before start time -> 422
    r_bad = c.post("/investigate", json={
        "logs": logs,
        "incident_start": "2026-10-09T12:00:00",
        "incident_end": "2026-10-09T11:00:00",
        "timezone": "UTC",
    })
    assert r_bad.status_code == 422

    # Unreadable garbage logs -> reliable == False
    r_garbage = c.post("/investigate", json={"logs": "garbage line 1\n??? not a log"})
    assert r_garbage.status_code == 200
    assert r_garbage.json()["ingest_report"]["reliable"] is False

    # UI serves expanded upload extensions, sections, subtle background, and no browser secret storage
    html = c.get("/").text
    assert ".log,.txt,.csv,.jsonl,.json" in html
    assert "1. Describe the incident" in html
    assert "2. Add evidence" in html
    assert "3. Review and analyze" in html
    assert "Welcome to AIRCAS" in html
    assert 'id="welcome-view"' in html
    assert 'id="tech-bg"' in html
    assert 'id="stage-tracker"' in html
    assert 'id="preset-report-btn"' in html
    assert 'id="preset-payment-btn"' in html
    assert 'id="copy-md-btn"' in html
    assert 'id="download-md-btn"' in html
    assert 'id="download-html-btn"' in html
    assert 'id="download-txt-btn"' in html
    assert 'id="print-report-btn"' in html
    assert 'id="tab-report"' in html
    assert "prefers-reduced-motion" in html
    assert "localStorage" not in html
    assert "sessionStorage" not in html


def test_execute_action_gate():
    allowed = c.post("/actions/execute", json={"action_key": "verify_deployment", "service": "payment-service"})
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "executed"

    blocked = c.post("/actions/execute", json={"action_key": "rollback_deployment", "confidence": 0.85, "service": "payment-service"})
    assert blocked.status_code == 403
