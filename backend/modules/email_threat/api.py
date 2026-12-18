"""Email threat analysis API integrated with SentinelX shared alert storage."""
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database import get_db
from models import SecurityAlert, SeverityEnum as DbSeverity, StatusEnum as DbStatus
from modules.email_threat.features import analyze_urls, email_address_error, parse_raw_email
from modules.email_threat.image_scan import scan_images
from modules.email_threat.model import load
from modules.email_threat.service import analyze_email

router = APIRouter(prefix="/email_threat", tags=["Email Threat"])
UI_PATH = Path(__file__).parent / "static" / "index.html"


class EmailIn(BaseModel):
    sender: Optional[str] = ""
    subject: Optional[str] = ""
    body: Optional[str] = ""
    attachments: List[str] = Field(default_factory=list)
    reply_to: Optional[str] = ""
    raw_email: Optional[str] = None
    employee_id: Optional[str] = "EMP000"
    images: List[Dict[str, str]] = Field(default_factory=list)


class UrlIn(BaseModel):
    text: str = ""


@router.get("/ui", include_in_schema=False)
def email_threat_ui():
    return FileResponse(UI_PATH)


@router.get("/health")
def health():
    load()
    return {"module": "email_threat", "status": "ok"}


@router.post("/inspect-urls")
def inspect_urls(payload: UrlIn):
    """Inspect URL structure only; never visit user-provided links."""
    urls = analyze_urls(payload.text[:20000])
    return {"urls": urls, "suspicious_count": sum(bool(item["reasons"]) for item in urls),
            "remote_reputation_checked": False}


@router.post("/analyze")
def analyze(email: EmailIn, db: Session = Depends(get_db)):
    raw_email = (email.raw_email or "").strip()
    sender, subject, body, reply_to = email.sender or "", email.subject or "", email.body or "", email.reply_to or ""
    raw_attachments = []
    if raw_email:
        parsed = parse_raw_email(raw_email)
        sender, subject, body, reply_to = (parsed["sender"], parsed["subject"],
                                           parsed["body"], parsed["reply_to"])
        raw_attachments = parsed["attachments"]
    if not (raw_email or subject.strip() or body.strip() or email.images):
        raise HTTPException(status_code=422, detail="Provide raw_email, a subject/body, or an image attachment.")
    for value, field in ((sender, "Sender"), (reply_to, "Reply-To")):
        error = email_address_error(value, field)
        if error:
            raise HTTPException(status_code=422, detail=error)
    try:
        image_scan = scan_images(email.images)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    image_text = image_scan.pop("extracted_text")
    if image_text:
        body = f"{body}\n\n[Text extracted from attached image]\n{image_text}".strip()
    attachments = raw_attachments + email.attachments + [image["filename"] for image in image_scan["images"]]
    result = analyze_email(sender, subject.strip(), body.strip(), attachments, reply_to,
                           None, email.employee_id or "EMP000")
    image_scan["embedded_urls"] = analyze_urls(image_text)
    image_scan["embedded_url_count"] = len(image_scan["embedded_urls"])
    result["image_scan"] = image_scan

    alert = result["alert"]
    if result["verdict"] != "legitimate":
        db_alert = SecurityAlert(
            employee_id=alert["employee_id"],
            module=alert["module"],
            event_type=alert["event_type"],
            severity=DbSeverity(alert["severity"]),
            risk_score=alert["risk_score"],
            status=DbStatus.open,
            details=alert["details"],
        )
        db.add(db_alert)
        db.commit()
        db.refresh(db_alert)
        result["alert_id"] = db_alert.id
        result["alert_saved"] = True
    else:
        result["alert_id"] = None
        result["alert_saved"] = False
    return result


@router.get("/alerts")
def get_email_alerts(db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).filter(SecurityAlert.module == "email_threat").all()
    return [{
        "id": alert.id,
        "employee_id": alert.employee_id,
        "module": alert.module,
        "event_type": alert.event_type,
        "severity": alert.severity.value if alert.severity else None,
        "risk_score": alert.risk_score,
        "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
        "status": alert.status.value if alert.status else None,
        "details": alert.details,
    } for alert in alerts]
