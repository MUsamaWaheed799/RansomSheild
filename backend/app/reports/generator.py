"""Security report generation (HTML, CSV, JSON)."""
import csv
import html
import io
import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.timeutil import utcnow
from app.models import ActivityLog, DetectionResult, MonitoredFile, SecurityIncident
from app.schemas.detection import incident_out


def build_report(db: Session) -> dict:
    incidents = [incident_out(i).model_dump(mode="json")
                 for i in db.scalars(select(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(200))]
    detections = db.scalars(select(DetectionResult).order_by(DetectionResult.created_at.desc()).limit(200)).all()
    sev = {s: db.scalar(select(func.count()).select_from(SecurityIncident).where(SecurityIncident.severity == s)) or 0
           for s in ("low", "medium", "high", "critical")}
    return {
        "generated_at": utcnow().isoformat() + "Z",
        "summary": {
            "monitored_files": db.scalar(select(func.count()).select_from(MonitoredFile).where(MonitoredFile.status != "missing")) or 0,
            "security_events": db.scalar(select(func.count()).select_from(ActivityLog)) or 0,
            "detection_windows": db.scalar(select(func.count()).select_from(DetectionResult)) or 0,
            "incidents": len(incidents),
            "incidents_by_severity": sev,
        },
        "incidents": incidents,
        "detections": [{"id": d.id, "time": d.created_at.isoformat(), "session": d.session_id, "rule": d.rule_score,
                        "ml": d.ml_score, "integrity": d.integrity_score, "final": d.final_score,
                        "severity": d.severity} for d in detections],
        "disclaimer": "Scores indicate suspicious file activity. They do not confirm ransomware.",
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_csv(report: dict) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["id", "created_at", "severity", "status", "detection_method", "title", "acknowledged_by"])
    for i in report["incidents"]:
        writer.writerow([i["id"], i["created_at"], i["severity"], i["status"], i["detection_method"],
                         i["title"], i["acknowledged_by"] or ""])
    return out.getvalue()


def to_html(report: dict) -> str:
    e = html.escape
    s = report["summary"]
    rows = "".join(
        f"<tr><td>{i['id']}</td><td>{e(i['created_at'])}</td><td class='{e(i['severity'])}'>{e(i['severity'])}</td>"
        f"<td>{e(i['status'])}</td><td>{e(i['detection_method'])}</td><td>{e(i['title'])}</td></tr>"
        for i in report["incidents"]) or "<tr><td colspan=6>No incidents recorded.</td></tr>"
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>RansomShield Security Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#0a1628}}h1{{color:#0f766e}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #cbd5e1;padding:6px 10px;text-align:left;font-size:14px}}
th{{background:#0a1628;color:#fff}}.critical{{color:#b91c1c;font-weight:700}}.high{{color:#c2410c;font-weight:700}}
.medium{{color:#b45309}}.cards span{{display:inline-block;margin:0 24px 12px 0}}</style></head><body>
<h1>RansomShield Security Report</h1><p>Generated {e(report['generated_at'])}</p>
<div class="cards"><span><b>{s['monitored_files']}</b> monitored files</span><span><b>{s['security_events']}</b> events</span>
<span><b>{s['detection_windows']}</b> analysed windows</span><span><b>{s['incidents']}</b> incidents</span></div>
<p>Incidents by severity: low {s['incidents_by_severity']['low']}, medium {s['incidents_by_severity']['medium']},
high {s['incidents_by_severity']['high']}, critical {s['incidents_by_severity']['critical']}</p>
<h2>Incidents</h2><table><tr><th>ID</th><th>Time (UTC)</th><th>Severity</th><th>Status</th><th>Method</th><th>Title</th></tr>{rows}</table>
<p><em>{e(report['disclaimer'])}</em></p></body></html>"""
