"""Translate raw Watchdog events into small, normalized FileEvent objects."""
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from watchdog.events import FileSystemEvent, FileSystemEventHandler

from app.core.timeutil import utcnow
from app.models.enums import EventType


@dataclass(frozen=True)
class FileEvent:
    session_id: str
    event_type: str
    src_path: str
    dest_path: str | None
    timestamp: datetime


class FileEventHandler(FileSystemEventHandler):
    """Handles created / modified / deleted / moved(renamed) events for FILES only.

    The handler does no database work: it just hands events to `emit` (a queue),
    so the Watchdog thread is never slowed down by disk or SQL operations.
    """

    def __init__(self, session_id: str, emit: Callable[[FileEvent], None]):
        super().__init__()
        self._session_id = session_id
        self._emit = emit

    def _send(self, event_type: EventType, src: str | bytes, dest: str | bytes | None = None):
        self._emit(
            FileEvent(
                session_id=self._session_id,
                event_type=event_type.value,
                src_path=os.fsdecode(src),
                dest_path=os.fsdecode(dest) if dest else None,
                timestamp=utcnow(),  # time of capture, not of database write
            )
        )

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._send(EventType.CREATED, event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._send(EventType.MODIFIED, event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._send(EventType.DELETED, event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._send(EventType.RENAMED, event.src_path, event.dest_path)
