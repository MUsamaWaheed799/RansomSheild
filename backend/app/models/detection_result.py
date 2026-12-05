from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.timeutil import utcnow
from app.database.base import Base
from app.models.enums import Severity, sql_in


class DetectionResult(Base):
    """Combined output of rule, ML and integrity analysis for one time window."""

    __tablename__ = "detection_results"
    __table_args__ = (
        CheckConstraint("rule_score BETWEEN 0 AND 100", name="ck_det_rule_score"),
        CheckConstraint("ml_score BETWEEN 0 AND 100", name="ck_det_ml_score"),
        CheckConstraint("integrity_score BETWEEN 0 AND 100", name="ck_det_integrity_score"),
        CheckConstraint("final_score BETWEEN 0 AND 100", name="ck_det_final_score"),
        CheckConstraint(f"severity IN ({sql_in(Severity)})", name="ck_det_severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    window_start: Mapped[datetime | None] = mapped_column(default=None)
    window_end: Mapped[datetime | None] = mapped_column(default=None)
    rule_score: Mapped[float] = mapped_column(default=0.0)
    ml_score: Mapped[float] = mapped_column(default=0.0)  # anomaly risk, NOT a probability
    ml_raw_score: Mapped[float | None] = mapped_column(default=None)  # raw Isolation Forest score
    integrity_score: Mapped[float] = mapped_column(default=0.0)
    final_score: Mapped[float] = mapped_column(default=0.0)
    severity: Mapped[str] = mapped_column(String(20), default=Severity.LOW.value)
    triggered_rules: Mapped[list] = mapped_column(JSON, default=list)
    explanation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)

    incidents: Mapped[list["SecurityIncident"]] = relationship(  # noqa: F821
        back_populates="detection"
    )
