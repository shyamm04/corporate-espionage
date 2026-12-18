"""FastAPI router. Member 1 can mount it with:
    from modules.email_threat.api import router as email_router
    app.include_router(email_router)
"""
from typing import List, Optional
from pathlib import Path
import os
import secrets

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .features import (analyze_sender, analyze_urls, email_address_error,
                       employee_id_issue, lookup_employee, parse_raw_email)
from .image_scan import scan_images
from .model import load
from .service import analyze_email, push_alert
from .detector import normalize_analysis_result
from .router import get_db, persist_shared_alert

router = APIRouter(prefix="/api/email_threat", tags=["email_threat"])
DIRECTORY_TEMPLATE = Path(__file__).resolve().parents[2] / "employee_directory_template.csv"
UI_FILE = Path(__file__).resolve().parent / "static" / "index.html"
employee_lookup_security = HTTPBasic(auto_error=False)


class EmailIn(BaseModel):
    sender: Optional[str] = Field("", max_length=512)
    subject: Optional[str] = Field("", max_length=998)
    body: Optional[str] = Field("", max_length=250000)
    attachments: Optional[List[str]] = Field(default_factory=list, max_items=50)
    reply_to: Optional[str] = Field("", max_length=512)
    raw_email: Optional[str] = Field(None, max_length=2 * 1024 * 1024)
    employee_id: Optional[str] = Field("EMP000", max_length=100)
    images: List[dict] = Field(default_factory=list, max_items=3)


class UrlIn(BaseModel):
    text: str = Field("", max_length=20000)


class SenderCheckIn(BaseModel):
    sender: str = Field("", max_length=512)
    employee_id: str = Field("", max_length=100)


@router.get("/ui", include_in_schema=False)
def email_threat_ui():
    return FileResponse(UI_FILE, media_type="text/html")


@router.get("/health")
def health():
    load()
    return {"module": "email_threat", "status": "ok"}


@router.get("/employee-directory-template", include_in_schema=False)
def download_employee_directory_template():
    """Download a blank CSV; real employee data must come from an authorized source."""
    return FileResponse(DIRECTORY_TEMPLATE, media_type="text/csv",
                        filename="employee_directory_template.csv")


def require_employee_lookup_access(
        credentials: Optional[HTTPBasicCredentials] = Depends(employee_lookup_security)) -> str:
    """Allow only explicitly configured host/manager accounts to read directory records."""
    accounts = (
        ("host", os.getenv("SENTINELX_EMPLOYEE_LOOKUP_HOST_USERNAME", ""),
         os.getenv("SENTINELX_EMPLOYEE_LOOKUP_HOST_PASSWORD", "")),
        ("manager", os.getenv("SENTINELX_EMPLOYEE_LOOKUP_MANAGER_USERNAME", ""),
         os.getenv("SENTINELX_EMPLOYEE_LOOKUP_MANAGER_PASSWORD", "")),
    )
    configured_usernames = [username for _, username, _ in accounts]
    configured_passwords = [password for _, _, password in accounts]
    if (any(not username or len(password) < 16 for _, username, password in accounts)
            or len(set(configured_usernames)) != len(configured_usernames)
            or len(set(configured_passwords)) != len(configured_passwords)):
        raise HTTPException(
            status_code=503,
            detail="Employee lookup access is not securely configured; set distinct host and manager usernames and passwords (passwords must be at least 16 characters).",
        )
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Host or manager credentials are required.",
            headers={"WWW-Authenticate": "Basic"},
        )

    supplied_username = credentials.username.encode("utf-8")
    supplied_password = credentials.password.encode("utf-8")
    matched_role = None
    for role, username, password in accounts:
        username_matches = secrets.compare_digest(supplied_username, username.encode("utf-8"))
        password_matches = secrets.compare_digest(supplied_password, password.encode("utf-8"))
        if username_matches and password_matches:
            matched_role = role
    if matched_role is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid host or manager credentials.",
            headers={"WWW-Authenticate": "Basic"},
        )
    return matched_role


@router.get("/employees/{employee_id}")
def get_employee(employee_id: str,
                 _authorized_role: str = Depends(require_employee_lookup_access)):
    """Look up an exact ID only after host/manager authentication and explicit opt-in."""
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
    """Return URL indicators for text being typed; this endpoint never fetches URLs."""
    urls = analyze_urls(payload.text[:20000])
    return {"urls": urls, "suspicious_count": sum(bool(item["reasons"]) for item in urls),
            "remote_reputation_checked": False}


@router.post("/inspect-sender")
def inspect_sender(payload: SenderCheckIn):
    """Check exact sender registration; return no directory records or names."""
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
def analyze(email: EmailIn, db=Depends(get_db)):
    raw_email = (email.raw_email or "").strip()
    subject = (email.subject or "").strip()
    body = (email.body or "").strip()
    sender = email.sender or ""
    reply_to = email.reply_to or ""
    raw_attachments = []
    email_authentication = {"header_present": False, "claims": [], "verified": False,
                            "note": "No uploaded Authentication-Results headers were supplied."}
    if raw_email:
        try:
            parsed = parse_raw_email(raw_email)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        sender, reply_to = parsed["sender"], parsed["reply_to"]
        subject, body = parsed["subject"], parsed["body"]
        raw_attachments = parsed["attachments"]
        email_authentication = parsed["authentication"]
    if not (raw_email or body or subject or email.images):
        raise HTTPException(status_code=422, detail="Provide raw_email, a subject/body, or an image attachment.")
    for candidate, field in ((sender, "Sender"), (reply_to, "Reply-To")):
        error = email_address_error(candidate, field)
        if error:
            raise HTTPException(status_code=422, detail=error)
    try:
        image_scan = scan_images(email.images)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    image_text = image_scan.pop("extracted_text")
    if image_text:
        body = f"{body}\n\n[Text extracted from attached image]\n{image_text}".strip()
    attachment_names = raw_attachments + list(email.attachments or [])
    attachment_names.extend(item["filename"] for item in image_scan["images"])
    result = analyze_email(sender, subject, body,
                           attachment_names, reply_to,
                           None, email.employee_id or "EMP000")
    image_scan["embedded_urls"] = analyze_urls(image_text)
    image_scan["embedded_url_count"] = len(image_scan["embedded_urls"])
    result["image_scan"] = image_scan
    result["email_authentication"] = email_authentication
    # Keep the existing UI response intact while mirroring detected alerts into
    # the shared cross-member table for Member 1/3/4 correlation.
    if callable(getattr(db, "commit", None)):
        normalized = normalize_analysis_result(result, employee_id=email.employee_id or "EMP000")
        shared_alert = normalized.get("alert")
        if shared_alert is not None:
            try:
                result["shared_alert"] = persist_shared_alert(db, shared_alert)
            except Exception as exc:
                raise HTTPException(status_code=503,
                                    detail="Analysis succeeded but shared alert sync failed.") from exc
        else:
            result["shared_alert"] = None
    result["alert_forwarded"] = push_alert(result["alert"])
    return result
