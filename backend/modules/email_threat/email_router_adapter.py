"""
Email Threat adapter router for integration host.

Member 2's api.py imports `from database import get_db` and
`from models import SecurityAlert, SeverityEnum, StatusEnum`.
Those names are registered in sys.modules by integration/main.py's
_bootstrap_vishnu(), so Member 2's code can be imported as-is.

This adapter:
  1. Imports Member 2's router (which uses Vishnu's DB session).
  2. Also wires a /api/email_threat/... prefix for the unified API.
  3. After each analysis, mirrors the alert into our shared `alerts` table
     so UEBA correlation and SENTRA can read it.
"""
from __future__ import annotations
import json, logging
from datetime import datetime
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import text
from db import get_db

logger = logging.getLogger(__name__)

# ── Import Member 2's router (unchanged) ──────────────────────
try:
    from modules.email_threat.api import router as _m2_router
    _m2_ok = True
except Exception as exc:
    logger.error("Email threat module import failed: %s", exc)
    _m2_ok = False
    _m2_router = None

# ── Adapter router (re-exports under /api/email_threat) ───────
adapter_router = APIRouter(prefix="/api/email_threat", tags=["Email Threat Detection"])


@adapter_router.post("/analyze")
async def analyze_and_mirror(request: Request, db: Session = Depends(get_db)):
    """
    Proxy to Member 2's analyze endpoint, then mirror any alert into
    the shared `alerts` table so UEBA correlation picks it up.
    """
    if not _m2_ok:
        return JSONResponse({"error": "Email threat module unavailable"}, status_code=503)

    # Forward to Member 2's handler directly (not HTTP – call it in-process)
    from modules.email_threat.api import analyze, EmailIn
    body = await request.json()
    email_in = EmailIn(**body)

    # Use Vishnu's DB session (registered in sys.modules as `database`)
    import database as vishnu_db
    vishnu_sess = vishnu_db.SessionLocal()
    try:
        result = analyze(email_in, db=vishnu_sess)
    finally:
        vishnu_sess.close()

    # Mirror into shared alerts table if a threat was found
    alert = result.get("alert", {})
    if result.get("verdict") != "legitimate" and alert.get("employee_id"):
        try:
            db.execute(text("""
                INSERT INTO alerts
                    (employee_id, module, event_type, severity, risk_score,
                     timestamp, status, details)
                VALUES
                    (:employee_id, :module, :event_type, :severity, :risk_score,
                     :timestamp, :status, CAST(:details AS jsonb))
                ON CONFLICT DO NOTHING
            """), {
                "employee_id": alert["employee_id"],
                "module":      "email_threat",
                "event_type":  alert.get("event_type", "suspicious_email"),
                "severity":    alert.get("severity", "low"),
                "risk_score":  int(alert.get("risk_score", 0)),
                "timestamp":   datetime.utcnow(),
                "status":      "open",
                "details":     json.dumps(alert.get("details", {})),
            })
            db.commit()
            logger.info("Email alert mirrored to shared alerts table for %s",
                        alert["employee_id"])
        except Exception as exc:
            logger.warning("Failed to mirror email alert: %s", exc)

    return result


@adapter_router.get("/alerts")
def get_email_alerts_unified(db: Session = Depends(get_db)):
    """Return email_threat alerts from the shared alerts table."""
    rows = db.execute(text("""
        SELECT * FROM alerts
        WHERE module = 'email_threat'
        ORDER BY timestamp DESC LIMIT 200
    """)).mappings().all()
    return [dict(r) for r in rows]


@adapter_router.get("/summary")
def get_email_summary(db: Session = Depends(get_db)):
    """KPI summary for the email threat dashboard section."""
    row = db.execute(text("""
        SELECT
          COUNT(*)                                              AS total_alerts,
          COUNT(*) FILTER (WHERE severity IN ('high','critical')) AS high,
          COUNT(*) FILTER (WHERE severity = 'medium')           AS medium,
          COUNT(*) FILTER (WHERE severity = 'low')              AS low,
          COUNT(*) FILTER (WHERE status = 'open')               AS open,
          COUNT(*) FILTER (WHERE event_type = 'phishing_email') AS phishing,
          COUNT(*) FILTER (WHERE event_type = 'suspicious_email') AS suspicious
        FROM alerts WHERE module = 'email_threat'
    """)).mappings().fetchone()
    return dict(row) if row else {}


@adapter_router.get("/health")
def email_health():
    if not _m2_ok:
        return {"module": "email_threat", "status": "unavailable"}
    try:
        from modules.email_threat.model import load
        load()
        return {"module": "email_threat", "status": "ok", "model": "loaded"}
    except Exception as exc:
        return {"module": "email_threat", "status": "degraded", "error": str(exc)}


# Also export Member 2's original router at /email_threat/... (unchanged)
original_router = _m2_router  # mounted at /email_threat by integration host
