from tests.conftest import ADMIN_PW, ANALYST_PW, VIEWER_PW, auth_headers


def test_login_success_returns_token_and_user(client):
    res = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert res.status_code == 200
    body = res.json()
    assert body["token_type"] == "bearer" and body["user"]["role"] == "admin"
    assert "password" not in str(body["user"])


def test_login_wrong_password_and_unknown_user_same_error(client):
    bad_pw = client.post("/api/auth/login", json={"username": "admin", "password": "nope"})
    unknown = client.post("/api/auth/login", json={"username": "ghost", "password": "nope"})
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json() == unknown.json()


def test_account_locks_after_repeated_failures(client):
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "viewer", "password": "wrong"})
    res = client.post("/api/auth/login", json={"username": "viewer", "password": VIEWER_PW})
    assert res.status_code == 423


def test_me_requires_token(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_me_returns_current_user(client):
    headers = auth_headers(client, "analyst", ANALYST_PW)
    assert client.get("/api/auth/me", headers=headers).json()["username"] == "analyst"


def test_rbac_only_admin_can_list_users(client):
    assert client.get("/api/users").status_code == 401
    viewer = auth_headers(client, "viewer", VIEWER_PW)
    analyst = auth_headers(client, "analyst", ANALYST_PW)
    admin = auth_headers(client, "admin", ADMIN_PW)
    assert client.get("/api/users", headers=viewer).status_code == 403
    assert client.get("/api/users", headers=analyst).status_code == 403
    res = client.get("/api/users", headers=admin)
    assert res.status_code == 200 and len(res.json()) == 3
    assert all("password" not in u for u in res.json())


def test_admin_creates_user_with_validation(client):
    admin = auth_headers(client, "admin", ADMIN_PW)
    good = {"username": "newuser", "email": "n@x.io", "password": "LongEnough#123", "role": "analyst"}
    assert client.post("/api/users", json=good, headers=admin).status_code == 201
    assert client.post("/api/users", json=good, headers=admin).status_code == 409
    weak = {**good, "username": "other", "email": "o@x.io", "password": "short"}
    assert client.post("/api/users", json=weak, headers=admin).status_code == 422
    bad_role = {**good, "username": "other", "email": "o@x.io", "role": "god"}
    assert client.post("/api/users", json=bad_role, headers=admin).status_code == 422
    # the new user can log in
    assert client.post("/api/auth/login", json={"username": "newuser", "password": good["password"]}).status_code == 200
