"""Rule-based detection engine. Every threshold comes from DetectionConfig (system_settings)."""
import os
from dataclasses import asdict, dataclass

from app.core.timeutil import utcnow
from app.detection.config import DetectionConfig, severity_for

RULE_CATALOG = {
    "R001": "Frequent file modifications",
    "R002": "Rename burst",
    "R003": "Mass deletion",
    "R004": "Extension change pattern",
    "R005": "Integrity changes",
    "R006": "Multiple indicators together",
}


@dataclass
class RuleHit:
    rule_id: str
    name: str
    description: str
    risk_score: float
    severity: str
    detected_at: str
    observed: float
    threshold: float

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RuleResult:
    hits: list[RuleHit]
    score: float  # 0-100, highest hit score


def _threshold_score(value: float, threshold: float) -> float:
    """0 below the threshold; 50 exactly at it; 100 at twice the threshold."""
    return 0.0 if value < threshold else min(100.0, 50.0 * value / threshold)


def evaluate(events, features: dict, cfg: DetectionConfig, integrity_changed: int = 0) -> RuleResult:
    now = utcnow().isoformat()
    ext_changes = sum(
        1
        for e in events
        if e.event_type == "renamed" and e.dest_path
        and os.path.splitext(e.file_path)[1].lower() != os.path.splitext(e.dest_path)[1].lower()
    )
    checks = [
        ("R001", features["modification_count"], cfg.max_modifications,
         "{v:.0f} file modifications in the window (threshold {t:.0f})"),
        ("R002", features["rename_count"], cfg.max_renames,
         "{v:.0f} file renames in the window (threshold {t:.0f})"),
        ("R003", features["deletion_count"], cfg.max_deletions,
         "{v:.0f} file deletions in the window (threshold {t:.0f})"),
        ("R004", ext_changes, cfg.max_extension_changes,
         "{v:.0f} renames changed the file extension (threshold {t:.0f})"),
        ("R005", integrity_changed, cfg.integrity_changes,
         "{v:.0f} files no longer match their SHA-256 baseline (threshold {t:.0f})"),
    ]
    hits: list[RuleHit] = []
    for rule_id, value, threshold, text in checks:
        score = _threshold_score(value, threshold)
        if score > 0:
            hits.append(RuleHit(rule_id, RULE_CATALOG[rule_id], text.format(v=value, t=threshold),
                                round(score, 1), severity_for(score, cfg), now, value, threshold))

    if len(hits) >= max(2, cfg.combined_min):
        score = min(100.0, 50.0 + 10.0 * len(hits))
        hits.append(RuleHit("R006", RULE_CATALOG["R006"],
                            f"{len(hits)} different suspicious indicators occurred together",
                            round(score, 1), severity_for(score, cfg), now, len(hits), cfg.combined_min))

    return RuleResult(hits=hits, score=max((h.risk_score for h in hits), default=0.0))
