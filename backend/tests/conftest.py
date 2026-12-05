import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # noqa: F401  (registers tables)
from app.database import crud
from app.database.base import Base
from app.database.session import get_db
from app.main import app
from app.models.enums import Role

ADMIN_PW = "AdminPass#2026"
ANALYST_PW = "AnalystPass#2026"
VIEWER_PW = "ViewerPass#2026"


@pytest.fixture()
def db_engine():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)


@pytest.fixture()
def session_factory(db_engine):
    return sessionmaker(bind=db_engine, autoflush=False, expire_on_commit=False)


@pytest.fixture()
def client(session_factory):
    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with session_factory() as db:
        crud.create_user(db, "admin", "admin@test.io", ADMIN_PW, Role.ADMIN)
        crud.create_user(db, "analyst", "analyst@test.io", ANALYST_PW, Role.ANALYST)
        crud.create_user(db, "viewer", "viewer@test.io", VIEWER_PW, Role.VIEWER)
    yield TestClient(app)
    app.dependency_overrides.clear()


def auth_headers(client: TestClient, username: str, password: str) -> dict:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


# ---------- fixtures for tests that need a real file-based database + watcher ----------
import time  # noqa: E402

from app.api.deps import get_current_user  # noqa: E402,F401
from app.core.config import settings  # noqa: E402
from app.monitoring.service import MonitoringService, get_monitoring_service  # noqa: E402


def wait_for(condition, timeout: float = 8.0, interval: float = 0.1):
    """Poll until condition() is truthy (file events arrive asynchronously)."""
    end = time.time() + timeout
    while time.time() < end:
        result = condition()
        if result:
            return result
        time.sleep(interval)
    return condition()


@pytest.fixture()
def file_env(tmp_path, monkeypatch):
    """Isolated authorized root + file-based SQLite DB + its own MonitoringService."""
    root = tmp_path / "authorized"
    root.mkdir()
    monkeypatch.setattr(settings, "authorized_root", str(root))

    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    service = MonitoringService(session_factory=factory)
    yield root, factory, service
    service.stop()
    engine.dispose()


@pytest.fixture()
def file_client(file_env):
    root, factory, service = file_env

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_monitoring_service] = lambda: service
    from app.database.init_db import seed_default_settings
    with factory() as db:
        crud.create_user(db, "admin", "admin@test.io", ADMIN_PW, Role.ADMIN)
        crud.create_user(db, "analyst", "analyst@test.io", ANALYST_PW, Role.ANALYST)
        crud.create_user(db, "viewer", "viewer@test.io", VIEWER_PW, Role.VIEWER)
        seed_default_settings(db)
    yield TestClient(app), root, factory
    app.dependency_overrides.clear()
