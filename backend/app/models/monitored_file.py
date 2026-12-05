from datetime import datetime

from sqlalchemy import CheckConstraint, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.timeutil import utcnow
from app.database.base import Base
from app.models.enums import FileStatus, sql_in


class MonitoredFile(Base):
    """A file under watch, with its SHA-256 baseline for integrity checks."""

    __tablename__ = "monitored_files"
    __table_args__ = (
        CheckConstraint(f"status IN ({sql_in(FileStatus)})", name="ck_files_status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    path: Mapped[str] = mapped_column(String(1024), unique=True, index=True)
    extension: Mapped[str] = mapped_column(String(32), default="")
    size_bytes: Mapped[int] = mapped_column(default=0)
    baseline_hash: Mapped[str | None] = mapped_column(String(64), default=None)
    current_hash: Mapped[str | None] = mapped_column(String(64), default=None)
    status: Mapped[str] = mapped_column(String(20), default=FileStatus.BASELINE.value)
    baseline_at: Mapped[datetime | None] = mapped_column(default=None)
    last_checked_at: Mapped[datetime | None] = mapped_column(default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    activity_logs: Mapped[list["ActivityLog"]] = relationship(back_populates="file")  # noqa: F821
