"""Importing this package registers every model with SQLAlchemy's metadata."""
from app.models.activity_log import ActivityLog
from app.models.detection_result import DetectionResult
from app.models.monitored_file import MonitoredFile
from app.models.security_incident import SecurityIncident
from app.models.system_setting import SystemSetting
from app.models.user import User

__all__ = [
    "ActivityLog",
    "DetectionResult",
    "MonitoredFile",
    "SecurityIncident",
    "SystemSetting",
    "User",
]
