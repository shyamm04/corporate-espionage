"""Shared SentinelX /email routes.

Mount with ``app.include_router(email_router)`` in the shared backend. Database
and shared schemas are imported lazily/fallback-safe so this package can still be
used by the standalone Member 2 demo without the shared backend present.
"""
from importlib import import_module
from datetime import datetime
import json
import os
from typing import Any, Dict, List, Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import MetaData, Table, insert, text

from .detector import analyze_message
from .features import email_address_error

try:
    AlertOut = getattr(import_module("schemas"), "AlertOut")
except (ImportError, AttributeError):
    try:
        AlertOut = getattr(import_module("backend.schemas"), "AlertOut")
    except (ImportError, AttributeError):
        class AlertOut(BaseModel):
            id: int
            employee_id: str
            module: str
            event_type: str
            severity: str
            risk_score: float
            timestamp: datetime
            status: str
            details: Dict


class AnalyzeEmailIn(BaseModel):
    sender: str = Field("", max_length=512)
    subject: str = Field("", max_length=998)
    body: str = Field("", max_length=250000)
    attachments: List[str] = Field(default_factory=list)
    reply_to: str = Field("", max_length=512)
    employee_id: str = Field("unknown", min_length=1, max_length=100)


class CleanResult(BaseModel):
    verdict: Literal["legitimate"]
    clean: bool = True
    risk_score: float
    explanation: List[str]


class PersistedAlertOut(AlertOut):
    """Email-analysis response includes the persisted alert's database ID."""
    id: int


AnalyzeResult = Union[PersistedAlertOut, CleanResult]
shared_router = APIRouter(prefix="/email", tags=["email_threat"])
master_prompt_router = APIRouter(prefix="/api/email-threat", tags=["email-threat"])
router = APIRouter()


def get_db():
    """Resolve the shared project's get_db dependency at request time."""
    # The standalone runner explicitly selects its local SQLite database. Prefer
    # it over any unrelated top-level ``database`` module on the Python path.
    if os.getenv("SENTINELX_LOCAL_DB_URL") and not os.getenv("DATABASE_URL"):
        local_database = import_module("modules.email_threat.local_db")
        yield from local_database.get_db()
        return
    candidates = ("database", "backend.database")
    for module_name in candidates:
        try:
            module = import_module(module_name)
            dependency = getattr(module, "get_db")
        except (ImportError, AttributeError):
            continue
        yield from dependency()
        return
    if os.getenv("SENTINELX_LOCAL_DB_URL") or os.getenv("DATABASE_URL"):
        local_database = import_module("modules.email_threat.local_db")
        yield from local_database.get_db()
        return
    raise HTTPException(status_code=503, detail="Shared backend database dependency is unavailable.")


def _mapping_rows(result) -> list:
    """Convert SQLAlchemy mapping results to plain dictionaries."""
    if hasattr(result, "mappings"):
        rows = [dict(row) for row in result.mappings().all()]
    else:
        rows = [dict(row) for row in result.fetchall()]
    for row in rows:
        details = row.get("details")
        if isinstance(details, str):
            try:
                row["details"] = json.loads(details)
            except json.JSONDecodeError:
                pass
    return rows


def _enum_text(value) -> str:
    """Normalize plain strings and Enum-backed DB fields to their wire value."""
    return str(getattr(value, "value", value))


def _shared_alert_model(db: Any = None):
    """Find the existing shared SQLAlchemy model without modifying shared files."""
    if callable(getattr(db, "get_bind", None)):
        try:
            if db.get_bind().dialect.name == "sqlite":
                module = import_module("modules.email_threat.local_db")
                return getattr(module, "SecurityAlert")
        except (ImportError, AttributeError):
            pass
    for module_name in ("models", "backend.models"):
        try:
            module = import_module(module_name)
        except ImportError:
            continue
        model = getattr(module, "SecurityAlert", None)
        if model is not None:
            return model
    return None


def _model_alert_values(model, alert: dict) -> dict:
    """Convert wire strings to Enum members required by shared ORM columns."""
    values = dict(alert)
    for field in ("event_type", "severity", "status"):
        column = model.__table__.columns.get(field)
        enum_class = getattr(getattr(column, "type", None), "enum_class", None)
        if enum_class is None or isinstance(values[field], enum_class):
            continue
        for member in enum_class:
            if member.value == values[field] or member.name.lower() == str(values[field]).lower():
                values[field] = member
                break
    return values


def _insert_reflected_alert(db, alert: dict) -> dict:
    """Insert through reflected SQLAlchemy types when no shared ORM model exists."""
    bind = db.get_bind()
    table = Table("security_alerts", MetaData(), autoload_with=bind)
    result = db.execute(insert(table).values(**alert).returning(*table.columns))
    row = result.mappings().first()
    if row is None:
        raise RuntimeError("The security_alerts insert returned no row.")
    return dict(row)


def persist_shared_alert(db: Any, alert: dict) -> dict:
    """Persist an email alert through the shared model/table, returning its row."""
    insert_sql = text("""
        INSERT INTO security_alerts
            (employee_id, module, event_type, severity, risk_score, timestamp, status, details)
        VALUES
            (:employee_id, :module, :event_type, :severity, :risk_score, :timestamp, :status, :details)
        RETURNING id, employee_id, module, event_type, severity, risk_score, timestamp, status, details
    """)
    try:
        model = _shared_alert_model(db)
        if model is not None:
            record = model(**_model_alert_values(model, alert))
            db.add(record)
            db.commit()
            db.refresh(record)
            return {field: getattr(record, field) for field in
                    ("id", "employee_id", "module", "event_type", "severity",
                     "risk_score", "timestamp", "status", "details")}
        if callable(getattr(db, "get_bind", None)):
            row = _insert_reflected_alert(db, alert)
            db.commit()
            return row
        # Compatibility for lightweight/non-ORM database adapters.
        pg_insert_sql = text(str(insert_sql).replace(":details)", "CAST(:details AS JSONB))"))
        saved = db.execute(pg_insert_sql, {**alert, "details": json.dumps(alert["details"])})
        row = _mapping_rows(saved)[0]
        db.commit()
        return row
    except Exception:
        db.rollback()
        raise


def _validate_message(payload: AnalyzeEmailIn) -> None:
    if len(payload.attachments) > 50:
        raise HTTPException(status_code=422, detail="A maximum of 50 attachment names is allowed.")
    if not any((payload.subject.strip(), payload.body.strip(), payload.attachments)):
        raise HTTPException(status_code=422, detail="Provide a subject, message body, or attachment name.")
    for address, field in ((payload.sender, "Sender"), (payload.reply_to, "Reply-To")):
        error = email_address_error(address, field)
        if error:
            raise HTTPException(status_code=422, detail=error)


def _date_filters(since: Optional[datetime], until: Optional[datetime]) -> None:
    if since and until and since > until:
        raise HTTPException(status_code=422, detail="since must be earlier than or equal to until.")


@shared_router.post("/analyze", response_model=AnalyzeResult)
def analyze_email(payload: AnalyzeEmailIn, db=Depends(get_db)):
    """Analyze a message; persist a shared alert for suspicious/phishing results."""
    _validate_message(payload)
    result = analyze_message(sender=payload.sender, subject=payload.subject,
                             body=payload.body, attachments=payload.attachments,
                             reply_to=payload.reply_to, employee_id=payload.employee_id)
    alert = result["alert"]
    if alert is None:
        return CleanResult(verdict="legitimate", clean=True,
                           risk_score=result["risk_score"], explanation=result["explanation"])
    try:
        row = persist_shared_alert(db, alert)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Could not persist email security alert.") from exc
    return row


@shared_router.get("/alerts", response_model=List[AlertOut])
def list_email_alerts(limit: int = Query(100, ge=1, le=500),
                      severity: Optional[Literal["critical", "high", "medium", "low"]] = None,
                      status: Optional[Literal["open", "under_investigation", "resolved"]] = None,
                      employee_id: Optional[str] = Query(None, max_length=100),
                      since: Optional[datetime] = None, until: Optional[datetime] = None,
                      db=Depends(get_db)):
    """Return recent email alerts, optionally filtered for analyst dashboards."""
    _date_filters(since, until)
    clauses = ["module = :module"]
    params: Dict[str, Any] = {"module": "email_threat", "limit": limit}
    for field, value in (("severity", severity), ("status", status)):
        if value is not None:
            clauses.append(f"CAST({field} AS TEXT) = :{field}")
            params[field] = value
    if employee_id is not None:
        clauses.append("employee_id = :employee_id")
        params["employee_id"] = employee_id
    if since is not None:
        clauses.append("timestamp >= :since")
        params["since"] = since
    if until is not None:
        clauses.append("timestamp <= :until")
        params["until"] = until
    query = text(f"""
        SELECT id, employee_id, module, event_type, severity, risk_score, timestamp, status, details
        FROM security_alerts
        WHERE {' AND '.join(clauses)}
        ORDER BY timestamp DESC, id DESC
        LIMIT :limit
    """)
    try:
        return _mapping_rows(db.execute(query, params))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Could not retrieve email threat alerts.") from exc


@shared_router.get("/summary")
def email_alert_summary(since: Optional[datetime] = None, until: Optional[datetime] = None,
                        db=Depends(get_db)):
    """Return email alert totals, optionally scoped to a dashboard time range."""
    _date_filters(since, until)
    clauses = ["module = :module"]
    params: Dict[str, Any] = {"module": "email_threat"}
    if since is not None:
        clauses.append("timestamp >= :since")
        params["since"] = since
    if until is not None:
        clauses.append("timestamp <= :until")
        params["until"] = until
    query = text(f"""
         SELECT CAST(severity AS TEXT) AS severity, CAST(status AS TEXT) AS status,
             COUNT(*) AS count
        FROM security_alerts
        WHERE {' AND '.join(clauses)}
        GROUP BY severity, status
    """)
    try:
        rows = _mapping_rows(db.execute(query, params))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Could not retrieve email alert summary.") from exc
    severities = {name: 0 for name in ("critical", "high", "medium", "low")}
    statuses = {name: 0 for name in ("open", "under_investigation", "resolved")}
    total = 0
    for row in rows:
        count = int(row["count"])
        severity = _enum_text(row["severity"])
        status = _enum_text(row["status"])
        total += count
        if severity in severities:
            severities[severity] += count
        if status in statuses:
            statuses[status] += count
    return {"total_alerts": total, "by_severity": severities, **statuses}


# Keep both team handoff contracts available: the teammate prompt uses /email,
# while the master prompt names /api/email-threat. The same handlers and feature
# logic power both route families, so there is one behavior and one persistence path.
master_prompt_router.add_api_route("/analyze", analyze_email, methods=["POST"],
                                   response_model=AnalyzeResult)
master_prompt_router.add_api_route("/alerts", list_email_alerts, methods=["GET"],
                                   response_model=List[AlertOut])
master_prompt_router.add_api_route("/summary", email_alert_summary, methods=["GET"])
router.include_router(shared_router)
router.include_router(master_prompt_router)
