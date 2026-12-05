"""Time helper: all timestamps are stored as naive UTC (SQLite has no timezone type)."""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
