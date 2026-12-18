
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .login_monitor import load_login_events, group_by_employee
from .detector import run_detection
from database import get_db
from models import SecurityAlert, SeverityEnum, StatusEnum

router = APIRouter(prefix="/network-ids", tags=["Network IDS"])


@router.post("/analyze")
def analyze_logins(db: Session = Depends(get_db)):
    events = load_login_events()
    grouped = group_by_employee(events)
    alerts = run_detection(grouped)

    saved = []

    for alert in alerts:
        record = SecurityAlert(
            employee_id=alert["employee_id"],
            module="network_ids",
            event_type=alert["event_type"],
            severity=SeverityEnum(alert["severity"]),
            risk_score=alert["risk_score"],
            status=StatusEnum(alert["status"]),
            details=alert["details"],
        )

        db.add(record)
        saved.append(alert)

    db.commit()

    return {
        "alerts_generated": len(saved),
        "alerts": saved
    }


@router.get("/alerts")
def get_alerts(db: Session = Depends(get_db)):
    rows = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.module == "network_ids")
        .order_by(SecurityAlert.timestamp.desc())
        .all()
    )

    return [
        {
            "id": row.id,
            "employee_id": row.employee_id,
            "module": row.module,
            "event_type": row.event_type,
            "severity": row.severity.value if row.severity else None,
            "risk_score": row.risk_score,
            "timestamp": row.timestamp,
            "status": row.status.value if row.status else None,
            "details": row.details,
        }
        for row in rows
    ]


@router.delete("/alerts")
def clear_alerts(db: Session = Depends(get_db)):
    deleted = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.module == "network_ids")
        .delete(synchronize_session=False)
    )

    db.commit()

    return {"deleted": deleted}
