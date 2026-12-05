"""Downloadable security reports."""
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.user import User
from app.reports import generator

router = APIRouter(prefix="/api/reports", tags=["reports"])

FORMATS = {
    "html": ("text/html", generator.to_html),
    "csv": ("text/csv", generator.to_csv),
    "json": ("application/json", generator.to_json),
}


@router.get("")
def list_reports(_user: User = Depends(get_current_user)):
    return [{
        "id": "security", "name": "Security summary report",
        "description": "Totals, incidents by severity and the full incident table.",
        "formats": list(FORMATS), "url": "/api/reports/security",
    }]


@router.get("/security")
def download_report(format: str = Query("html", pattern="^(html|csv|json)$"),
                    db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    media_type, render = FORMATS[format]
    report = generator.build_report(db)
    body = render(report)
    return Response(body, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="ransomshield-report.{format}"'})
