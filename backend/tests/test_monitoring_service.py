import pytest
from sqlalchemy import select

from app.models import ActivityLog, MonitoredFile
from app.monitoring.path_guard import PathNotAuthorized
from app.monitoring.service import MonitoringError
from tests.conftest import wait_for


def event_types(factory, session_id):
    with factory() as db:
        return set(db.scalars(select(ActivityLog.event_type).where(ActivityLog.session_id == session_id)))


def test_captures_create_modify_rename_delete(file_env):
    root, factory, service = file_env
    (root / "demo").mkdir()
    session_id = service.start("demo", started_by="tester")

    f = root / "demo" / "report.txt"
    f.write_text("hello")
    f.write_text("hello again")
    renamed = root / "demo" / "report_v2.txt"
    f.rename(renamed)
    renamed.unlink()

    assert wait_for(lambda: event_types(factory, session_id) >= {"created", "modified", "renamed", "deleted"}), \
        f"only saw {event_types(factory, session_id)}"

    with factory() as db:
        logs = db.scalars(select(ActivityLog).where(ActivityLog.session_id == session_id)).all()
        assert all(l.event_id and l.timestamp and l.session_id == session_id for l in logs)
        rename = next(l for l in logs if l.event_type == "renamed")
        assert rename.file_path.endswith("report.txt") and rename.dest_path.endswith("report_v2.txt")
        row = db.scalar(select(MonitoredFile).where(MonitoredFile.path.endswith("report_v2.txt")))
        assert row is not None and row.status == "missing"  # deleted last
    service.stop()
    assert not service.status()["running"]


def test_existing_files_are_indexed_and_status_reports_counts(file_env):
    root, factory, service = file_env
    (root / "demo").mkdir()
    (root / "demo" / "old.txt").write_text("already here")
    service.start("demo")
    status = service.status()
    assert status["running"] and status["monitored_files"] == 1 and status["session_id"]
    (root / "demo" / "new.txt").write_text("fresh")
    assert wait_for(lambda: service.status()["events_captured"] >= 1)
    assert service.status()["monitored_files"] == 2


def test_subscribers_receive_saved_events(file_env):
    root, _factory, service = file_env
    (root / "demo").mkdir()
    received = []
    service.subscribers.append(lambda batch: received.extend(batch))
    service.start("demo")
    (root / "demo" / "a.txt").write_text("x")
    assert wait_for(lambda: any(e["event_type"] == "created" for e in received))


def test_directories_are_ignored(file_env):
    root, factory, service = file_env
    (root / "demo").mkdir()
    sid = service.start("demo")
    (root / "demo" / "subfolder").mkdir()
    (root / "demo" / "subfolder" / "inner.txt").write_text("x")
    assert wait_for(lambda: "created" in event_types(factory, sid))
    with factory() as db:
        paths = db.scalars(select(ActivityLog.file_path).where(ActivityLog.session_id == sid)).all()
    assert all(p.endswith(".txt") for p in paths)  # no event rows for the folder itself


def test_cannot_start_twice_or_outside_root(file_env, tmp_path):
    root, _factory, service = file_env
    (root / "demo").mkdir()
    service.start("demo")
    with pytest.raises(MonitoringError):
        service.start("demo")
    service.stop()
    with pytest.raises(PathNotAuthorized):
        service.start(str(tmp_path))
    assert not service.status()["running"]


def test_stop_when_not_running_is_safe(file_env):
    _root, _factory, service = file_env
    service.stop()
    assert service.status()["running"] is False
