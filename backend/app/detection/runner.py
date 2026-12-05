"""Background analysis runner: analyses the monitored session in time windows."""
import threading
from datetime import timedelta

from sqlalchemy.orm import sessionmaker

from app.alerts.manager import manager
from app.core.logging_config import security_log
from app.core.timeutil import utcnow
from app.database.session import SessionLocal
from app.detection.config import load_config
from app.detection.pipeline import run_analysis
from app.monitoring.service import MonitoringService, monitoring_service
from app.schemas.detection import DetectionOut, incident_out

SAFETY_LAG = timedelta(seconds=1)  # events are written to the DB shortly after they happen


def publish_results(detection, incident) -> None:
    if detection is not None:
        manager.publish({"type": "detection", "data": DetectionOut.model_validate(detection).model_dump(mode="json")})
    if incident is not None:
        manager.publish({"type": "incident", "data": incident_out(incident).model_dump(mode="json")})


class AnalysisRunner:
    def __init__(self, service: MonitoringService, session_factory: sessionmaker | None = None, ml=None):
        self.service = service
        self._factory = session_factory
        self._ml = ml
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sid: str | None = None
        self._last_end = None

    def _db(self):
        return (self._factory or SessionLocal)()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="analysis-runner", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.wait(0.5):
            try:
                self._tick()
            except Exception:
                security_log.exception("Analysis runner error")

    def _tick(self) -> None:
        sid = self.service.current_session_id
        if sid != self._sid:
            if self._sid and self._last_end:  # session ended: analyse whatever is left
                self._analyze(self._sid, self._last_end, utcnow() + SAFETY_LAG)
            self._sid, self._last_end = sid, self.service.session_started_at
            return
        if sid is None:
            return
        with self._db() as db:
            window = load_config(db).window_seconds
        now = utcnow()
        if (now - self._last_end).total_seconds() >= window + SAFETY_LAG.total_seconds():
            end = now - SAFETY_LAG
            self._analyze(sid, self._last_end, end)
            self._last_end = end

    def _analyze(self, sid, start, end) -> None:
        with self._db() as db:
            detection, incident = run_analysis(db, sid, start, end, ml=self._ml)
            if detection is None:
                return
            publish_results(detection, incident)
            if incident and incident.severity == "critical" and load_config(db).auto_suspend:
                security_log.warning("AUTO-SUSPEND: critical incident %s, stopping monitoring", incident.id)
                self.service.stop()
                manager.publish({"type": "monitoring", "data": self.service.status()})


analysis_runner = AnalysisRunner(monitoring_service)
