from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database import get_db
from schemas import FileEventIn, AlertOut
from models import FileEvent, SecurityAlert
from modules.dlp.detector import analyze_file_event
from modules.dlp.classifier import classify_file
from datetime import datetime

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
    alert_data = analyze_file_event(event.model_dump())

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
    return alerts

@router.get("/file-events")
def get_file_events(db: Session = Depends(get_db)):
    return db.query(FileEvent).all()
