from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.timeutil import utcnow
from app.database.base import Base
from app.models.enums import DetectionMethod, IncidentStatus, Severity, sql_in


class SecurityIncident(Base):
    __tablename__ = "security_incidents"
    __table_args__ = (
        CheckConstraint(f"severity IN ({sql_in(Severity)})", name="ck_inc_severity"),
        CheckConstraint(f"status IN ({sql_in(IncidentStatus)})", name="ck_inc_status"),
        CheckConstraint(
            f"detection_method IN ({sql_in(DetectionMethod)})", name="ck_inc_method"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    detection_id: Mapped[int | None] = mapped_column(
        ForeignKey("detection_results.id", ondelete="SET NULL"), default=None, index=True
    )
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20))
    detection_method: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default=IncidentStatus.OPEN.value, index=True)
    acknowledged_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)

    detection: Mapped["DetectionResult | None"] = relationship(back_populates="incidents")  # noqa: F821
    acknowledged_by: Mapped["User | None"] = relationship(  # noqa: F821
        back_populates="acknowledged_incidents"
    )
