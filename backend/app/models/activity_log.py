import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.timeutil import utcnow
from app.database.base import Base
from app.models.enums import EventType, sql_in


class ActivityLog(Base):
    """One file-system event captured by the monitoring engine."""

    __tablename__ = "activity_logs"
    __table_args__ = (
        CheckConstraint(f"event_type IN ({sql_in(EventType)})", name="ck_activity_event_type"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String(36), unique=True, default=lambda: str(uuid.uuid4())
    )
    session_id: Mapped[str] = mapped_column(String(64), index=True)  # monitoring session
    file_id: Mapped[int | None] = mapped_column(
        ForeignKey("monitored_files.id", ondelete="SET NULL"), default=None, index=True
    )
    file_path: Mapped[str] = mapped_column(String(1024))
    dest_path: Mapped[str | None] = mapped_column(String(1024), default=None)  # for renames
    event_type: Mapped[str] = mapped_column(String(20))
    timestamp: Mapped[datetime] = mapped_column(default=utcnow, index=True)

    file: Mapped["MonitoredFile | None"] = relationship(back_populates="activity_logs")  # noqa: F821
