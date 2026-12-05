"""Shared enumerations (stored as short strings with CHECK constraints)."""
import enum


class Role(str, enum.Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class EventType(str, enum.Enum):
    CREATED = "created"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, enum.Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class DetectionMethod(str, enum.Enum):
    RULE = "rule"
    ML = "ml"
    INTEGRITY = "integrity"
    COMBINED = "combined"


class FileStatus(str, enum.Enum):
    BASELINE = "baseline"
    UNCHANGED = "unchanged"
    MODIFIED = "modified"
    MISSING = "missing"


def sql_in(enum_cls: type[enum.Enum]) -> str:
    """Build the inside of a SQL IN (...) list for CHECK constraints."""
    return ", ".join(f"'{e.value}'" for e in enum_cls)
