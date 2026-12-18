"""
FastAPI router for the UEBA module.

Prefix: /api/ueba
Registered in backend/main.py via:
    app.include_router(ueba_router)
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from db import get_db
from modules.ueba import service
from modules.ueba.repository import (
    get_activity,
    get_alert_by_id,
    get_all_employee_ids,
    get_ueba_alerts,
    update_alert_status,
)
from modules.ueba.schemas import (
    AlertRead,
    AlertStatusUpdate,
    DashboardSummary,
    EmployeeDetail,
    EmployeeListItem,
    RunPipelineResponse,
    SimulateResponse,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/ueba", tags=["UEBA — Insider Threat Intelligence"])


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@router.get("/health", summary="Module health check")
def health(db: Session = Depends(get_db)):
    """Returns the health status of the UEBA module."""
    try:
        ids = get_all_employee_ids(db)
        return {
            "status": "ok",
            "module": "ueba",
            "employees_in_db": len(ids),
        }
    except Exception as exc:
        logger.error("Health check failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------


@router.post("/run", response_model=RunPipelineResponse, summary="Run the full UEBA pipeline")
def run_pipeline(db: Session = Depends(get_db)):
    """
    Runs the full pipeline: baselines → anomaly detection → risk scoring →
    alert emission for all employees.
    """
    try:
        result = service.run_pipeline(db)
        return result
    except Exception as exc:
        logger.exception("Pipeline run failed")
        raise HTTPException(status_code=500, detail=str(exc))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------


@router.get("/summary", response_model=DashboardSummary, summary="Dashboard KPI summary")
def get_summary(db: Session = Depends(get_db)):
    """High-level KPI summary: employees monitored, risk distribution, etc."""
    try:
        return service.get_dashboard_summary(db)
    except Exception as exc:
        logger.exception("Summary fetch failed")
        raise HTTPException(status_code=500, detail=str(exc))


# ---------------------------------------------------------------------------
# Employees
# ---------------------------------------------------------------------------


@router.get(
    "/employees",
    response_model=list[EmployeeListItem],
    summary="List employees with risk scores",
)
def list_employees(
    level: Optional[str] = Query(None, description="Filter by level: low/medium/high"),
    search: Optional[str] = Query(None, description="Search by employee_id prefix"),
    db: Session = Depends(get_db),
):
    """Returns all employees with their current risk score and level, sorted by score."""
    employees = service.get_employee_list(db)
    if level:
        employees = [e for e in employees if e["level"] == level]
    if search:
        employees = [e for e in employees if e["employee_id"].lower().startswith(search.lower())]
    return employees


@router.get(
    "/employees/{employee_id}",
    summary="Employee detail: history, baselines, risk breakdown",
)
def get_employee(employee_id: str, db: Session = Depends(get_db)):
    """
    Returns full detail for one employee:
    - 60-day activity history
    - Behavioural baselines per metric
    - Risk score component breakdown
    - Correlated cross-module alerts
    """
    detail = service.get_employee_detail(db, employee_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Employee {employee_id} not found")
    return detail


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@router.get("/alerts", response_model=list[AlertRead], summary="List UEBA alerts")
def list_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity"),
    status: Optional[str] = Query(None, description="Filter by status"),
    employee_id: Optional[str] = Query(None, description="Filter by employee_id"),
    db: Session = Depends(get_db),
):
    """Returns UEBA alerts with optional filters for severity, status and employee."""
    alerts = get_ueba_alerts(db, severity=severity, status=status, employee_id=employee_id)
    return alerts


@router.patch(
    "/alerts/{alert_id}/status",
    summary="Update alert status (open → investigating → closed)",
)
def update_status(
    alert_id: int,
    body: AlertStatusUpdate,
    db: Session = Depends(get_db),
):
    """Update the status of a UEBA alert.  Allowed transitions: open → investigating → closed."""
    alert = get_alert_by_id(db, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    if alert["module"] != "ueba":
        raise HTTPException(
            status_code=403,
            detail="UEBA module can only update its own alerts",
        )

    # Validate transition
    transitions = {"open": ["investigating"], "investigating": ["closed"], "closed": []}
    allowed = transitions.get(alert["status"], [])
    if body.status not in allowed and body.status != alert["status"]:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid transition: {alert['status']} → {body.status}. "
                   f"Allowed: {allowed}",
        )

    success = update_alert_status(db, alert_id, body.status)
    if not success:
        raise HTTPException(status_code=500, detail="Status update failed")
    return {"id": alert_id, "status": body.status}


# ---------------------------------------------------------------------------
# Simulate
# ---------------------------------------------------------------------------


@router.post("/simulate/reset", summary="Reset demo data to normal baseline")
def simulate_reset(
    employee_id: str = Query(default="EMP104"),
    db: Session = Depends(get_db),
):
    """Resets the demo employee to their normal 60-day history (removes the anomaly day)."""
    try:
        service.reset_demo(db, employee_id)
        return {"message": f"Demo reset for {employee_id}. Normal data restored."}
    except Exception as exc:
        logger.exception("Reset failed for %s", employee_id)
        raise HTTPException(status_code=500, detail=str(exc))


@router.post(
    "/simulate/{employee_id}",
    response_model=SimulateResponse,
    summary="Inject demo anomaly scenario and re-score",
)
def simulate(employee_id: str, db: Session = Depends(get_db)):
    """
    Injects the anomaly scenario for the specified employee (default EMP104):
    - Login at ~02:30
    - ~300 confidential files accessed
    - ~150 downloads
    - Multiple failed logins

    Re-runs scoring and returns the resulting risk assessment.
    """
    try:
        if not get_activity(db, employee_id):
            raise HTTPException(
                status_code=404,
                detail=f"Employee {employee_id} not found — nothing to simulate",
            )
        risk = service.inject_hero_anomaly(db, employee_id)
        # Retrieve the most recent alert id
        alerts = get_ueba_alerts(db, employee_id=employee_id)
        alert_id = alerts[0]["id"] if alerts else None
        return SimulateResponse(
            employee_id=employee_id,
            message=f"Anomaly injected for {employee_id}. Risk score: {risk.score}/100 ({risk.level.upper()}).",
            risk=risk,
            alert_id=alert_id,
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Simulate failed for %s", employee_id)
        raise HTTPException(status_code=500, detail=str(exc))
