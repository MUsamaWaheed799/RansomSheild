from tests.conftest import ADMIN_PW, VIEWER_PW, auth_headers, wait_for


def test_requires_authentication(file_client):
    client, _root, _f = file_client
    assert client.get("/api/monitoring/status").status_code == 401
    assert client.post("/api/monitoring/start", json={"directory": "demo"}).status_code == 401
    assert client.get("/api/events").status_code == 401


def test_viewer_can_read_but_not_control(file_client):
    client, root, _f = file_client
    (root / "demo").mkdir()
    viewer = auth_headers(client, "viewer", VIEWER_PW)
    assert client.get("/api/monitoring/status", headers=viewer).status_code == 200
    assert client.get("/api/events", headers=viewer).status_code == 200
    assert client.post("/api/monitoring/start", json={"directory": "demo"}, headers=viewer).status_code == 403
    assert client.post("/api/monitoring/stop", headers=viewer).status_code == 403


def test_full_monitoring_flow_over_api(file_client):
    client, root, _f = file_client
    (root / "demo").mkdir()
    admin = auth_headers(client, "admin", ADMIN_PW)

    res = client.post("/api/monitoring/start", json={"directory": "demo"}, headers=admin)
    assert res.status_code == 200 and res.json()["running"] is True
    session_id = res.json()["session_id"]
    assert client.post("/api/monitoring/start", json={"directory": "demo"}, headers=admin).status_code == 409

    (root / "demo" / "doc.txt").write_text("hello")
    assert wait_for(lambda: client.get("/api/events", params={"session_id": session_id}, headers=admin).json()["total"] >= 1)

    page = client.get("/api/events", params={"session_id": session_id, "event_type": "created", "limit": 5}, headers=admin).json()
    assert page["total"] >= 1 and all(e["event_type"] == "created" for e in page["items"])
    assert page["items"][0]["file_path"].endswith("doc.txt")

    stopped = client.post("/api/monitoring/stop", headers=admin)
    assert stopped.status_code == 200 and stopped.json()["running"] is False


def test_unauthorized_directories_rejected(file_client, tmp_path):
    client, _root, _f = file_client
    admin = auth_headers(client, "admin", ADMIN_PW)
    for bad in ["../", str(tmp_path), "missing-folder"]:
        res = client.post("/api/monitoring/start", json={"directory": bad}, headers=admin)
        assert res.status_code == 400, bad
    assert client.get("/api/monitoring/status", headers=admin).json()["running"] is False


def test_event_query_validation(file_client):
    client, _root, _f = file_client
    admin = auth_headers(client, "admin", ADMIN_PW)
    assert client.get("/api/events", params={"event_type": "exploded"}, headers=admin).status_code == 422
    assert client.get("/api/events", params={"limit": 9999}, headers=admin).status_code == 422
