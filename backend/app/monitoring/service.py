"""Monitoring service: runs the Watchdog observer and stores events in SQLite.

Flow:  Watchdog thread -> FileEventHandler -> queue -> writer thread -> database
"""
import os
import queue
import threading
import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker
from watchdog.observers import Observer

from app.core.logging_config import security_log
from app.core.timeutil import utcnow
from app.database.session import SessionLocal
from app.models import ActivityLog, MonitoredFile
from app.models.enums import EventType, FileStatus
from app.monitoring.event_handler import FileEvent, FileEventHandler
from app.monitoring.path_guard import resolve_authorized_dir

MAX_INDEXED_FILES = 10_000  # safety cap when scanning an existing folder
_STOP = object()  # sentinel that tells the writer thread to finish


class MonitoringError(Exception):
    """Raised for invalid state changes (e.g. starting twice)."""


class MonitoringService:
    def __init__(self, session_factory: sessionmaker | None = None):
        self._session_factory = session_factory
        self._lock = threading.RLock()
        self._observer: Observer | None = None
        self._worker: threading.Thread | None = None
        self._queue: queue.Queue = queue.Queue()
        self._session_id: str | None = None
        self._directory: Path | None = None
        self._started_at: datetime | None = None
        self._started_by: str | None = None
        # Later phases (detection, WebSocket alerts) subscribe here to receive saved events.
        self.subscribers: list[Callable[[list[dict]], None]] = []

    # ---------------------------------------------------------------- helpers
    def _db(self) -> Session:
        return (self._session_factory or SessionLocal)()

    @property
    def is_running(self) -> bool:
        return self._observer is not None

    @property
    def current_session_id(self) -> str | None:
        return self._session_id if self.is_running else None

    @property
    def session_started_at(self) -> datetime | None:
        return self._started_at if self.is_running else None

    # ---------------------------------------------------------------- control
    def start(self, directory: str, started_by: str = "system") -> str:
        """Start monitoring an authorized directory. Returns the new session id."""
        with self._lock:
            if self.is_running:
                raise MonitoringError("Monitoring is already running")

            path = resolve_authorized_dir(directory)  # raises PathNotAuthorized
            self._index_existing_files(path)

            self._queue = queue.Queue()
            self._session_id = f"sess-{uuid.uuid4().hex[:12]}"
            self._directory = path
            self._started_at = utcnow()
            self._started_by = started_by

            handler = FileEventHandler(self._session_id, self._queue.put)
            observer = Observer()
            observer.schedule(handler, str(path), recursive=True)
            observer.start()
            self._observer = observer

            self._worker = threading.Thread(target=self._consume, name="event-writer", daemon=True)
            self._worker.start()

            security_log.info(
                "Monitoring started: session=%s dir=%s by=%s", self._session_id, path, started_by
            )
            return self._session_id

    def stop(self) -> None:
        """Stop monitoring (safe to call when nothing is running)."""
        with self._lock:
            if not self.is_running:
                return
            self._observer.stop()
            self._observer.join(timeout=5)
            self._queue.put(_STOP)  # let the writer flush everything still queued
            self._worker.join(timeout=10)
            security_log.info("Monitoring stopped: session=%s", self._session_id)
            self._observer = None
            self._worker = None

    def status(self) -> dict:
        with self._lock:
            running = self.is_running
            info = {
                "running": running,
                "session_id": self._session_id if running else None,
                "directory": str(self._directory) if running else None,
                "started_at": self._started_at if running else None,
                "started_by": self._started_by if running else None,
                "events_captured": 0,
                "monitored_files": 0,
            }
            if running:
                with self._db() as db:
                    info["events_captured"] = db.scalar(
                        select(func.count()).select_from(ActivityLog)
                        .where(ActivityLog.session_id == self._session_id)
                    )
                    info["monitored_files"] = db.scalar(
                        select(func.count()).select_from(MonitoredFile).where(
                            MonitoredFile.path.startswith(str(self._directory) + os.sep, autoescape=True),
                            MonitoredFile.status != FileStatus.MISSING.value,
                        )
                    )
            return info

    # ------------------------------------------------------------ file index
    def _index_existing_files(self, root: Path) -> None:
        """Register files that already exist so later events can be linked to them."""
        with self._db() as db:
            known = set(
                db.scalars(
                    select(MonitoredFile.path).where(
                        MonitoredFile.path.startswith(str(root) + os.sep, autoescape=True)
                    )
                )
            )
            added = 0
            for dirpath, _dirs, files in os.walk(root):
                for name in files:
                    full = os.path.join(dirpath, name)
                    if full in known or os.path.islink(full):
                        continue
                    if added >= MAX_INDEXED_FILES:
                        security_log.warning("File index cap reached (%d files)", MAX_INDEXED_FILES)
                        db.commit()
                        return
                    db.add(self._new_file_row(full))
                    added += 1
            db.commit()

    @staticmethod
    def _new_file_row(path: str) -> MonitoredFile:
        try:
            size = os.stat(path).st_size
        except OSError:
            size = 0
        return MonitoredFile(
            path=path,
            extension=os.path.splitext(path)[1].lower(),
            size_bytes=size,
            status=FileStatus.BASELINE.value,
        )

    # ---------------------------------------------------------- writer thread
    def _consume(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                return
            batch, stop = [item], False
            while len(batch) < 200:  # write in small batches for efficiency
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                if nxt is _STOP:
                    stop = True
                    break
                batch.append(nxt)
            self._persist(batch)
            if stop:
                return

    def _persist(self, events: list[FileEvent]) -> None:
        saved: list[dict] = []
        try:
            with self._db() as db:
                for ev in events:
                    file_row = self._apply_to_file_table(db, ev)
                    db.flush()
                    log = ActivityLog(
                        session_id=ev.session_id,
                        file_id=file_row.id if file_row else None,
                        file_path=ev.src_path,
                        dest_path=ev.dest_path,
                        event_type=ev.event_type,
                        timestamp=ev.timestamp,
                    )
                    db.add(log)
                    db.flush()
                    saved.append(
                        {
                            "event_id": log.event_id,
                            "session_id": ev.session_id,
                            "event_type": ev.event_type,
                            "file_path": ev.src_path,
                            "dest_path": ev.dest_path,
                            "timestamp": ev.timestamp.isoformat(),
                        }
                    )
                db.commit()
        except Exception:  # never let one bad batch kill the writer thread
            security_log.exception("Failed to store %d file events", len(events))
            return
        for callback in list(self.subscribers):
            try:
                callback(saved)
            except Exception:
                security_log.exception("Event subscriber failed")

    def _apply_to_file_table(self, db: Session, ev: FileEvent) -> MonitoredFile | None:
        """Keep the monitored_files table in step with what happened on disk."""
        def find(path: str) -> MonitoredFile | None:
            return db.scalar(select(MonitoredFile).where(MonitoredFile.path == path))

        if ev.event_type == EventType.DELETED.value:
            row = find(ev.src_path)
            if row:
                row.status = FileStatus.MISSING.value
            return row

        if ev.event_type == EventType.RENAMED.value and ev.dest_path:
            src_row, dest_row = find(ev.src_path), find(ev.dest_path)
            if src_row and dest_row and src_row.id != dest_row.id:
                src_row.status = FileStatus.MISSING.value  # destination already tracked
                return dest_row
            row = src_row or dest_row
            if row is None:
                row = self._new_file_row(ev.dest_path)
                db.add(row)
            else:
                row.path = ev.dest_path
                row.extension = os.path.splitext(ev.dest_path)[1].lower()
                if row.status == FileStatus.MISSING.value:
                    row.status = FileStatus.BASELINE.value
            return row

        # created / modified
        row = find(ev.src_path)
        if row is None:
            row = self._new_file_row(ev.src_path)
            db.add(row)
        else:
            try:
                row.size_bytes = os.stat(ev.src_path).st_size
            except OSError:
                pass
            if row.status == FileStatus.MISSING.value:
                row.status = FileStatus.BASELINE.value
        return row


# One shared instance for the whole application.
monitoring_service = MonitoringService()


def get_monitoring_service() -> MonitoringService:
    """FastAPI dependency (tests override this)."""
    return monitoring_service
