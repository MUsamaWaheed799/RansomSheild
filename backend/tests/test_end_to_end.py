"""Full workflow: real file activity -> Watchdog -> DB -> analysis runner -> detection + incident."""
from sqlalchemy import select

from app.detection.runner import AnalysisRunner
from app.models import DetectionResult, SecurityIncident, SystemSetting
from tests.conftest import wait_for


def test_burst_of_file_activity_creates_incident(file_env):
    root, factory, service = file_env
    (root / "demo").mkdir()
    with factory() as db:
        db.add(SystemSetting(key="rule.window_seconds", value="2", description=""))
        db.commit()
    runner = AnalysisRunner(service, session_factory=factory)
    runner.start()
    try:
        service.start("demo", started_by="e2e")
        files = [root / "demo" / f"doc{i}.txt" for i in range(30)]
        for f in files:                      # harmless burst: create, modify x3, rename, delete
            f.write_text("sample")
        for f in files:
            for n in range(3):
                with f.open("a") as h:
                    h.write(f"edit {n}\n")
        renamed = [f.rename(f.with_suffix(".simulated")) for f in files]
        for f in renamed[:15]:
            f.unlink()

        def high_incident():
            with factory() as db:
                return db.scalars(select(SecurityIncident).where(SecurityIncident.severity.in_(["high", "critical"]))).first()

        assert wait_for(high_incident, timeout=20), "no high/critical incident was created"
        with factory() as db:
            det = db.scalars(select(DetectionResult).order_by(DetectionResult.final_score.desc())).first()
            assert det.rule_score >= 50 and det.ml_score > 50 and det.final_score >= 60
    finally:
        runner.stop()
        service.stop()


def test_normal_editing_stays_below_incident_level(file_env):
    root, factory, service = file_env
    (root / "demo").mkdir()
    with factory() as db:
        db.add(SystemSetting(key="rule.window_seconds", value="2", description=""))
        db.commit()
    runner = AnalysisRunner(service, session_factory=factory)
    runner.start()
    try:
        service.start("demo")
        for i in range(3):
            (root / "demo" / f"note{i}.txt").write_text("hello")
        def has_detection():
            with factory() as db:
                return db.scalars(select(DetectionResult)).first() is not None

        assert wait_for(has_detection, timeout=15)
        with factory() as db:
            assert db.scalars(select(SecurityIncident)).first() is None
            assert all(d.severity == "low" for d in db.scalars(select(DetectionResult)))
    finally:
        runner.stop()
        service.stop()
