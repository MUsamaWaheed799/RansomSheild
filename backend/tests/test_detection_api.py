from datetime import timedelta

from app.alerts.manager import manager
from app.core.timeutil import utcnow
from app.detection.pipeline import run_analysis
from tests.conftest import ADMIN_PW, ANALYST_PW, VIEWER_PW, auth_headers, wait_for
from tests.test_pipeline import add_events


def seed_burst(factory, sid="seed"):
    start = utcnow()
    with factory() as db:
        add_events(db, sid, "modified", 80, start)
        add_events(db, sid, "renamed", 20, start, dest_ext="locked", prefix="g")
        run_analysis(db, sid, start - timedelta(seconds=1), start + timedelta(seconds=10))


def test_detections_incidents_and_rbac(file_client):
    client, _root, factory = file_client
    seed_burst(factory)
    viewer = auth_headers(client, "viewer", VIEWER_PW)
    analyst = auth_headers(client, "analyst", ANALYST_PW)

    page = client.get("/api/detections", headers=viewer).json()
    assert page["total"] == 1 and page["items"][0]["severity"] == "critical"
    assert client.get("/api/detections", params={"min_severity": "critical"}, headers=viewer).json()["total"] == 1
    assert client.get(f"/api/detections/{page['items'][0]['id']}", headers=viewer).status_code == 200
    assert client.get("/api/detections/9999", headers=viewer).status_code == 404

    inc = client.get("/api/incidents", headers=viewer).json()["items"][0]
    assert inc["status"] == "open" and inc["acknowledged_by"] is None
    assert client.patch(f"/api/incidents/{inc['id']}", json={"status": "acknowledged"}, headers=viewer).status_code == 403
    done = client.patch(f"/api/incidents/{inc['id']}", json={"status": "acknowledged"}, headers=analyst).json()
    assert done["status"] == "acknowledged" and done["acknowledged_by"] == "analyst" and done["acknowledged_at"]
    assert client.patch(f"/api/incidents/{inc['id']}", json={"status": "bogus"}, headers=analyst).status_code == 422
    assert client.get("/api/incidents", params={"status": "open"}, headers=viewer).json()["total"] == 0


def test_dashboard_stats_shape_and_values(file_client):
    client, _root, factory = file_client
    seed_burst(factory)
    admin = auth_headers(client, "admin", ADMIN_PW)
    stats = client.get("/api/dashboard/stats", headers=admin).json()
    assert stats["totals"]["security_events"] == 100 and stats["totals"]["critical_incidents"] == 1
    assert stats["severity_distribution"]["critical"] == 1 and len(stats["events_timeline"]) == 30
    assert {r["rule_id"] for r in stats["rule_stats"]} >= {"R001", "R006"}
    assert stats["ml_stats"]["windows_flagged"] == 1 and len(stats["recent_events"]) == 10


def test_ml_info_returns_real_metrics(file_client):
    client, _root, _f = file_client
    info = client.get("/api/detections/ml/info", headers=auth_headers(client, "viewer", VIEWER_PW)).json()
    assert info["available"] and "f1" in info["metrics"] and "not ransomware probabilities" in info["disclaimer"]


def test_reports_download_formats(file_client):
    client, _root, factory = file_client
    seed_burst(factory)
    h = auth_headers(client, "viewer", VIEWER_PW)
    assert client.get("/api/reports", headers=h).json()[0]["formats"] == ["html", "csv", "json"]
    html = client.get("/api/reports/security?format=html", headers=h)
    assert html.status_code == 200 and "RansomShield Security Report" in html.text
    assert "attachment" in html.headers["content-disposition"]
    assert client.get("/api/reports/security?format=csv", headers=h).text.splitlines()[0].startswith("id,created_at")
    assert client.get("/api/reports/security?format=json", headers=h).json()["summary"]["incidents"] == 1
    assert client.get("/api/reports/security?format=exe", headers=h).status_code == 422
    assert client.get("/api/reports/security").status_code == 401


def test_settings_update_validation(file_client):
    client, _root, _f = file_client
    admin = auth_headers(client, "admin", ADMIN_PW)
    analyst = auth_headers(client, "analyst", ANALYST_PW)
    assert client.put("/api/settings", json={"values": {"rule.max_renames": "5"}}, headers=analyst).status_code == 403
    ok = client.put("/api/settings", json={"values": {"rule.max_renames": "5"}}, headers=admin)
    assert ok.status_code == 200 and {s["key"]: s["value"] for s in ok.json()["settings"]}["rule.max_renames"] == "5"
    assert client.put("/api/settings", json={"values": {"weight.rule": "0.9"}}, headers=admin).status_code == 422  # sum != 1
    assert client.put("/api/settings", json={"values": {"severity.high": "20"}}, headers=admin).status_code == 422
    assert client.put("/api/settings", json={"values": {"nope": "1"}}, headers=admin).status_code == 422
    assert client.put("/api/settings", json={"values": {"rule.max_renames": "abc"}}, headers=admin).status_code == 422
    both = {"weight.rule": "0.5", "weight.ml": "0.3", "weight.integrity": "0.2"}
    assert client.put("/api/settings", json={"values": both}, headers=admin).status_code == 200


def test_integrity_endpoints_and_changed_file_alert(file_client):
    client, root, _f = file_client
    (root / "demo").mkdir()
    files = [root / "demo" / f"f{i}.txt" for i in range(4)]
    for f in files:
        f.write_text("original")
    analyst = auth_headers(client, "analyst", ANALYST_PW)
    viewer = auth_headers(client, "viewer", VIEWER_PW)
    assert client.post("/api/integrity/baseline", json={"directory": "demo"}, headers=viewer).status_code == 403
    assert client.post("/api/integrity/baseline", json={"directory": "../"}, headers=analyst).status_code == 400
    assert client.post("/api/integrity/baseline", json={"directory": "demo"}, headers=analyst).json()["files_hashed"] == 4

    clean = client.post("/api/integrity/verify", json={"directory": "demo"}, headers=analyst).json()
    assert clean["findings"] == [] and clean["incident"] is None

    for f in files:
        f.write_text("tampered")
    bad = client.post("/api/integrity/verify", json={"directory": "demo"}, headers=analyst).json()
    assert len(bad["findings"]) == 4 and "does not confirm ransomware" in bad["note"]
    assert bad["incident"]["detection_method"] in ("integrity", "combined")
    listing = client.get("/api/integrity/files", params={"status": "modified"}, headers=viewer).json()
    assert listing["total"] == 4 and listing["items"][0]["baseline_hash"] != listing["items"][0]["current_hash"]


def test_suspend_monitoring_is_safe_and_updates_incident(file_client, file_env):
    client, root, factory = file_client
    _r, _f, service = file_env
    (root / "demo").mkdir()
    analyst = auth_headers(client, "analyst", ANALYST_PW)
    client.post("/api/monitoring/start", json={"directory": "demo"}, headers=analyst)
    (root / "demo" / "keep.txt").write_text("still here")
    seed_burst(factory)
    inc_id = client.get("/api/incidents", headers=analyst).json()["items"][0]["id"]
    res = client.post(f"/api/incidents/{inc_id}/suspend-monitoring", headers=analyst)
    assert res.status_code == 200 and res.json()["status"] == "investigating"
    assert client.get("/api/monitoring/status", headers=analyst).json()["running"] is False
    assert (root / "demo" / "keep.txt").read_text() == "still here"  # nothing on disk was touched


def test_analyze_now_requires_running_session(file_client):
    client, _root, _f = file_client
    analyst = auth_headers(client, "analyst", ANALYST_PW)
    assert client.post("/api/detections/analyze-now", headers=analyst).status_code == 409


def test_websocket_requires_token_and_receives_alerts(file_client):
    client, _root, _f = file_client
    from starlette.websockets import WebSocketDisconnect
    import pytest
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/alerts?token=bad"):
            pass
    token = auth_headers(client, "viewer", VIEWER_PW)["Authorization"].split()[1]
    with client.websocket_connect(f"/ws/alerts?token={token}") as ws:
        assert wait_for(lambda: len(manager._connections) == 1)
        manager.publish({"type": "detection", "data": {"severity": "critical"}})
        assert ws.receive_json() == {"type": "detection", "data": {"severity": "critical"}}
