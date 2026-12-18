"""Email threat analysis API integrated with SentinelX shared alert storage."""
from pathlib import Path
import os
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database import get_db
from models import SecurityAlert, SeverityEnum as DbSeverity, StatusEnum as DbStatus
from modules.email_threat.features import (analyze_sender, analyze_urls, email_address_error,
                                           employee_id_issue, lookup_employee, parse_raw_email)
from modules.email_threat.image_scan import scan_images
from modules.email_threat.model import load
from modules.email_threat.service import analyze_email

router = APIRouter(prefix="/email_threat", tags=["Email Threat"])
UI_PATH = Path(__file__).parent / "static" / "index.html"
DIRECTORY_TEMPLATE = Path(__file__).resolve().parents[2] / "employee_directory_template.csv"


class EmailIn(BaseModel):
    sender: Optional[str] = Field("", max_length=512)
    subject: Optional[str] = Field("", max_length=998)
    body: Optional[str] = Field("", max_length=250000)
    attachments: List[str] = Field(default_factory=list, max_items=50)
    reply_to: Optional[str] = Field("", max_length=512)
    raw_email: Optional[str] = Field(None, max_length=2 * 1024 * 1024)
    employee_id: Optional[str] = Field("EMP000", max_length=100)
    images: List[Dict[str, str]] = Field(default_factory=list, max_items=3)


class UrlIn(BaseModel):
    text: str = Field("", max_length=20000)


class SenderCheckIn(BaseModel):
    sender: str = Field("", max_length=512)
    employee_id: str = Field("", max_length=100)


@router.get("/ui", include_in_schema=False)
def email_threat_ui():
    return FileResponse(UI_PATH)


@router.get("/health")
def health():
    load()
    return {"module": "email_threat", "status": "ok"}


@router.get("/employee-directory-template", include_in_schema=False)
def download_employee_directory_template():
    return FileResponse(DIRECTORY_TEMPLATE, media_type="text/csv",
                        filename="employee_directory_template.csv")


@router.get("/employees/{employee_id}")
def get_employee(employee_id: str):
    """Return only exact, unique directory matches; lookup is explicitly opt-in."""
    if os.getenv("SENTINELX_ENABLE_EMPLOYEE_LOOKUP", "").lower() != "true":
        raise HTTPException(status_code=404, detail="Employee lookup is not enabled.")
    if len(employee_id) > 100:
        raise HTTPException(status_code=422, detail="Employee ID is too long.")
    employee = lookup_employee(employee_id)
    if employee is None:
        issue = employee_id_issue(employee_id)
        if issue:
            raise HTTPException(status_code=422, detail=issue)
        raise HTTPException(status_code=404, detail="No unique employee record found for this ID.")
    return {"source": "configured_authorized_directory", "employee": employee}


@router.post("/inspect-urls")
def inspect_urls(payload: UrlIn):
    """Inspect URL structure only; never visit user-provided links."""
    urls = analyze_urls(payload.text[:20000])
    return {"urls": urls, "suspicious_count": sum(bool(item["reasons"]) for item in urls),
            "remote_reputation_checked": False}


@router.post("/inspect-sender")
def inspect_sender(payload: SenderCheckIn):
    error = email_address_error(payload.sender, "Sender")
    if error:
        raise HTTPException(status_code=422, detail=error)
    result = analyze_sender(payload.sender, employee_id=payload.employee_id)
    check = result["employee_directory"]
    if not check["configured"]:
        return {"configured": False, "status": "not_configured",
                "message": "No approved employee directory configured."}
    if check["matched"]:
        return {"configured": True, "status": "verified",
                "message": "Exact sender address and employee ID match."}
    notes = check.get("notes", [])
    detail = " ".join(notes)
    return {"configured": True, "status": "review",
            "message": (detail + " Verify through a trusted channel.") if detail else
            "Sender or employee ID does not exactly match the approved directory. Verify through a trusted channel.",
            "near_match": bool(check.get("similarity") and check["similarity"] >= 0.75)}


@router.post("/analyze")
def analyze(email: EmailIn, db: Session = Depends(get_db)):
    raw_email = (email.raw_email or "").strip()
    sender, subject, body, reply_to = email.sender or "", email.subject or "", email.body or "", email.reply_to or ""
    raw_attachments = []
    email_authentication = {"header_present": False, "claims": [], "verified": False,
                            "note": "No uploaded Authentication-Results headers were supplied."}
    if raw_email:
        try:
            parsed = parse_raw_email(raw_email)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        sender, subject, body, reply_to = (parsed["sender"], parsed["subject"],
                                           parsed["body"], parsed["reply_to"])
        raw_attachments = parsed["attachments"]
        email_authentication = parsed["authentication"]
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
    result["email_authentication"] = email_authentication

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
