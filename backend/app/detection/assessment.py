"""Threat assessment: combine rule, ML and integrity risk into one 0-100 score."""
from dataclasses import dataclass

from app.detection.config import SEVERITY_ORDER, DetectionConfig, severity_for


@dataclass
class Assessment:
    final_score: float
    severity: str
    escalated: bool
    explanation: str


def assess(rule: float, ml: float, integrity: float, cfg: DetectionConfig) -> Assessment:
    total_w = (cfg.weight_rule + cfg.weight_ml + cfg.weight_integrity) or 1.0
    wr, wm, wi = (cfg.weight_rule / total_w, cfg.weight_ml / total_w, cfg.weight_integrity / total_w)
    final = max(0.0, min(100.0, wr * rule + wm * ml + wi * integrity))
    severity = severity_for(final, cfg)

    # Individual high-priority findings stay visible even when the weighted score is lower:
    # one component >= floor keeps severity at least High; two agreeing components make it Critical.
    strong = sum(1 for score in (rule, ml, integrity) if score >= cfg.component_floor)
    floor = "critical" if strong >= 2 else "high" if strong == 1 else "low"
    escalated = SEVERITY_ORDER[floor] > SEVERITY_ORDER[severity]
    if escalated:
        severity = floor

    text = (f"Combined risk {final:.0f}/100 = {wr:.2f}x rule {rule:.0f} + {wm:.2f}x ML {ml:.0f} "
            f"+ {wi:.2f}x integrity {integrity:.0f} -> {severity.upper()}.")
    if escalated:
        text += (f" Severity was raised to {severity} because {strong} individual finding(s) "
                 f"scored {cfg.component_floor:.0f} or more.")
    text += " This indicates suspicious file activity; it is not confirmation of ransomware."
    return Assessment(round(final, 1), severity, escalated, text)
