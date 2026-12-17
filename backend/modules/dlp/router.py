from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from database import get_db
from schemas import FileEventIn
from models import FileEvent, SecurityAlert
from modules.dlp.detector import analyze_file_event
from modules.dlp.classifier import classify_file

router = APIRouter(prefix="/dlp", tags=["DLP"])

@router.post("/analyze", response_model=dict)
def analyze_event(event: FileEventIn, db: Session = Depends(get_db)):
    # Save file event
    db_event = FileEvent(
        employee_id=event.employee_id,
        file_name=event.file_name,
        file_classification=classify_file(event.file_name),
        action=event.action,
        destination=event.destination,
        file_count=event.file_count,
    )
    db.add(db_event)
    db.commit()

    # Run DLP detection
    alert_data = analyze_file_event(event.model_dump(), db)

    if alert_data is None:
        return {"status": "clean", "message": "No threat detected"}

    # Save alert
    db_alert = SecurityAlert(
        employee_id=alert_data["employee_id"],
        module=alert_data["module"],
        event_type=alert_data["event_type"],
        severity=alert_data["severity"],
        risk_score=alert_data["risk_score"],
        status=alert_data["status"],
        details=alert_data["details"],
    )
    db.add(db_alert)
    db.commit()
    db.refresh(db_alert)

    return {
        "status": "alert",
        "alert": alert_data
    }

@router.get("/alerts")
def get_dlp_alerts(db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).filter(SecurityAlert.module == "dlp").all()
    return [
        {
            "id": a.id,
            "employee_id": a.employee_id,
            "module": a.module,
            "event_type": a.event_type,
            "severity": a.severity.value if a.severity else None,
            "risk_score": a.risk_score,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            "status": a.status.value if a.status else None,
            "details": a.details,
        }
        for a in alerts
    ]

@router.get("/file-events")
def get_file_events(db: Session = Depends(get_db)):
    events = db.query(FileEvent).all()
    return [
        {
            "id": e.id,
            "employee_id": e.employee_id,
            "file_name": e.file_name,
            "file_classification": e.file_classification,
            "action": e.action,
            "destination": e.destination,
            "file_count": e.file_count,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        }
        for e in events
    ]

@router.get("/alerts/{employee_id}")
def get_alerts_by_employee(employee_id: str, db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).filter(
        SecurityAlert.module == "dlp",
        SecurityAlert.employee_id == employee_id
    ).all()
    return [
        {
            "id": a.id,
            "employee_id": a.employee_id,
            "module": a.module,
            "event_type": a.event_type,
            "severity": a.severity.value if a.severity else None,
            "risk_score": a.risk_score,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            "status": a.status.value if a.status else None,
            "details": a.details,
        }
        for a in alerts
    ]


@router.get("/summary")
def get_dlp_summary(db: Session = Depends(get_db)):
    """Returns alert counts by severity — used by the dashboard header stats."""
    from sqlalchemy import func as sqlfunc
    from models import SeverityEnum as SE

    alerts = db.query(SecurityAlert).filter(SecurityAlert.module == "dlp").all()
    total = len(alerts)
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in alerts:
        if a.severity:
            by_severity[a.severity.value] = by_severity.get(a.severity.value, 0) + 1

    return {
        "total_alerts": total,
        "by_severity": by_severity,
        "open": sum(1 for a in alerts if a.status and a.status.value == "open"),
        "under_investigation": sum(1 for a in alerts if a.status and a.status.value == "under_investigation"),
        "resolved": sum(1 for a in alerts if a.status and a.status.value == "resolved"),
    }


@router.get("/explain/{alert_id}")
def explain_alert(alert_id: int, db: Session = Depends(get_db)):
    """Explains in plain English why a DLP alert was triggered — Explainable AI feature."""
    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == alert_id,
        SecurityAlert.module == "dlp"
    ).first()

    if not alert:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")

    d = alert.details or {}
    reasons = []
    recommendations = []

    if d.get("permission_check") == "failed":
        reasons.append(
            f"{alert.employee_id} accessed '{d.get('file_name')}' which is classified as "
            f"'{d.get('classification')}' but their role does not permit this access level."
        )
        recommendations.append("Revoke file access and review employee permissions immediately.")

    if d.get("file_count", 1) >= 50:
        reasons.append(
            f"{alert.employee_id} downloaded {d.get('file_count')} files in a single session. "
            f"Normal behaviour is under 50 files. This volume is abnormal."
        )
        recommendations.append("Suspend download privileges and request manager approval.")

    dest = d.get("destination") or ""
    if dest:
        reasons.append(
            f"The file was transferred to an external destination: '{dest}'. "
            f"Confidential files must not leave the corporate network."
        )
        recommendations.append("Block the transfer, quarantine the file, and escalate to security team.")

    return {
        "alert_id": alert_id,
        "employee_id": alert.employee_id,
        "severity": alert.severity.value if alert.severity else None,
        "risk_score": alert.risk_score,
        "why_flagged": reasons,
        "recommendations": recommendations,
        "file": d.get("file_name"),
        "classification": d.get("classification"),
    }
