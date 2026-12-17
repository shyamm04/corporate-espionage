"""
Database read/write for the UEBA module.

Creates ueba_activity, ueba_baseline, ueba_risk_scores and reads/writes
the shared alerts table.  Never modifies rows that belong to other modules.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

from modules.ueba.config import DEDUP_WINDOW_HOURS
from modules.ueba.schemas import Alert, ActivityRecord, BaselineRecord, EmployeeRisk

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# DDL — idempotent table creation
# ---------------------------------------------------------------------------

_DDL_UEBA_ACTIVITY = """
CREATE TABLE IF NOT EXISTS ueba_activity (
    id                        SERIAL PRIMARY KEY,
    employee_id               VARCHAR(16) NOT NULL,
    date                      DATE        NOT NULL,
    login_hour                FLOAT,
    files_accessed            INTEGER     NOT NULL DEFAULT 0,
    confidential_files_accessed INTEGER   NOT NULL DEFAULT 0,
    downloads                 INTEGER     NOT NULL DEFAULT 0,
    failed_logins             INTEGER     NOT NULL DEFAULT 0,
    device_count              INTEGER     NOT NULL DEFAULT 1,
    off_hours_flag            BOOLEAN     NOT NULL DEFAULT FALSE,
    UNIQUE (employee_id, date)
);
"""

_DDL_UEBA_BASELINE = """
CREATE TABLE IF NOT EXISTS ueba_baseline (
    employee_id VARCHAR(16)   NOT NULL,
    metric      VARCHAR(64)   NOT NULL,
    mean        FLOAT         NOT NULL,
    std         FLOAT         NOT NULL,
    median      FLOAT         NOT NULL,
    mad         FLOAT         NOT NULL,
    updated_at  TIMESTAMP     NOT NULL DEFAULT NOW(),
    PRIMARY KEY (employee_id, metric)
);
"""

_DDL_UEBA_RISK_SCORES = """
CREATE TABLE IF NOT EXISTS ueba_risk_scores (
    id            SERIAL      PRIMARY KEY,
    employee_id   VARCHAR(16) NOT NULL,
    score         INTEGER     NOT NULL,
    level         VARCHAR(16) NOT NULL,
    components    JSONB       NOT NULL DEFAULT '[]',
    recommendation TEXT       NOT NULL DEFAULT '',
    computed_at   TIMESTAMP   NOT NULL DEFAULT NOW()
);
"""

_DDL_SHARED_ALERTS = """
CREATE TABLE IF NOT EXISTS alerts (
    id          SERIAL       PRIMARY KEY,
    employee_id VARCHAR(16)  NOT NULL,
    module      VARCHAR(32)  NOT NULL,
    event_type  VARCHAR(64)  NOT NULL,
    severity    VARCHAR(16)  NOT NULL,
    risk_score  INTEGER      NOT NULL,
    timestamp   TIMESTAMP    NOT NULL,
    status      VARCHAR(32)  NOT NULL DEFAULT 'open',
    details     JSONB        NOT NULL DEFAULT '{}'
);
"""


def init_ueba_tables(db: Session) -> None:
    """Create all UEBA-owned tables (and the shared alerts table) if they don't exist."""
    for ddl in [
        _DDL_SHARED_ALERTS,
        _DDL_UEBA_ACTIVITY,
        _DDL_UEBA_BASELINE,
        _DDL_UEBA_RISK_SCORES,
    ]:
        db.execute(text(ddl))
    db.commit()
    logger.info("UEBA tables initialised (idempotent)")


# ---------------------------------------------------------------------------
# ueba_activity
# ---------------------------------------------------------------------------


def upsert_activity(db: Session, records: list[ActivityRecord]) -> int:
    """Insert or update activity rows.  Returns the number of rows upserted."""
    if not records:
        return 0
    sql = text(
        """
        INSERT INTO ueba_activity
            (employee_id, date, login_hour, files_accessed,
             confidential_files_accessed, downloads, failed_logins,
             device_count, off_hours_flag)
        VALUES
            (:employee_id, :date, :login_hour, :files_accessed,
             :confidential_files_accessed, :downloads, :failed_logins,
             :device_count, :off_hours_flag)
        ON CONFLICT (employee_id, date)
        DO UPDATE SET
            login_hour                   = EXCLUDED.login_hour,
            files_accessed               = EXCLUDED.files_accessed,
            confidential_files_accessed  = EXCLUDED.confidential_files_accessed,
            downloads                    = EXCLUDED.downloads,
            failed_logins                = EXCLUDED.failed_logins,
            device_count                 = EXCLUDED.device_count,
            off_hours_flag               = EXCLUDED.off_hours_flag
        """
    )
    db.execute(sql, [r.model_dump() for r in records])
    db.commit()
    logger.debug("Upserted %d activity rows", len(records))
    return len(records)


def get_activity(
    db: Session,
    employee_id: str,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Return activity rows for one employee, optionally date-filtered."""
    where = "WHERE employee_id = :eid"
    params: dict[str, Any] = {"eid": employee_id}
    if start_date:
        where += " AND date >= :start"
        params["start"] = start_date
    if end_date:
        where += " AND date <= :end"
        params["end"] = end_date
    rows = db.execute(
        text(f"SELECT * FROM ueba_activity {where} ORDER BY date"), params
    ).mappings().all()
    return [dict(r) for r in rows]


def get_all_employee_ids(db: Session) -> list[str]:
    """Return every distinct employee_id in ueba_activity."""
    rows = db.execute(
        text("SELECT DISTINCT employee_id FROM ueba_activity ORDER BY employee_id")
    ).fetchall()
    return [r[0] for r in rows]


def delete_activity_for_employee(db: Session, employee_id: str) -> None:
    db.execute(text("DELETE FROM ueba_activity WHERE employee_id = :eid"), {"eid": employee_id})
    db.commit()


# ---------------------------------------------------------------------------
# ueba_baseline
# ---------------------------------------------------------------------------


def upsert_baseline(db: Session, records: list[BaselineRecord]) -> int:
    if not records:
        return 0
    sql = text(
        """
        INSERT INTO ueba_baseline (employee_id, metric, mean, std, median, mad, updated_at)
        VALUES (:employee_id, :metric, :mean, :std, :median, :mad, :updated_at)
        ON CONFLICT (employee_id, metric)
        DO UPDATE SET
            mean       = EXCLUDED.mean,
            std        = EXCLUDED.std,
            median     = EXCLUDED.median,
            mad        = EXCLUDED.mad,
            updated_at = EXCLUDED.updated_at
        """
    )
    db.execute(sql, [r.model_dump() for r in records])
    db.commit()
    return len(records)


def get_baseline(db: Session, employee_id: str) -> dict[str, dict[str, float]]:
    """Return {metric: {mean, std, median, mad}} for one employee."""
    rows = db.execute(
        text("SELECT metric, mean, std, median, mad FROM ueba_baseline WHERE employee_id = :eid"),
        {"eid": employee_id},
    ).mappings().all()
    return {r["metric"]: dict(r) for r in rows}


def get_global_baseline(db: Session) -> dict[str, dict[str, float]]:
    """Return aggregate baseline across all employees (peer-group fallback)."""
    rows = db.execute(
        text(
            """
            SELECT metric,
                   AVG(mean)   AS mean,
                   AVG(std)    AS std,
                   AVG(median) AS median,
                   AVG(mad)    AS mad
            FROM ueba_baseline
            GROUP BY metric
            """
        )
    ).mappings().all()
    return {r["metric"]: dict(r) for r in rows}


# ---------------------------------------------------------------------------
# ueba_risk_scores
# ---------------------------------------------------------------------------


def upsert_risk_score(db: Session, risk: EmployeeRisk) -> int:
    """Insert a new risk score row and return its id."""
    sql = text(
        """
        INSERT INTO ueba_risk_scores (employee_id, score, level, components, recommendation, computed_at)
        VALUES (:employee_id, :score, :level, CAST(:components AS jsonb), :recommendation, :computed_at)
        RETURNING id
        """
    )
    row = db.execute(
        sql,
        {
            "employee_id": risk.employee_id,
            "score": risk.score,
            "level": risk.level,
            "components": json.dumps([c.model_dump() for c in risk.components]),
            "recommendation": risk.recommendation,
            "computed_at": risk.computed_at,
        },
    ).fetchone()
    db.commit()
    return row[0]  # type: ignore[index]


def get_latest_risk_score(db: Session, employee_id: str) -> Optional[dict[str, Any]]:
    """Return the most recent risk score row for an employee."""
    row = db.execute(
        text(
            """
            SELECT * FROM ueba_risk_scores
            WHERE employee_id = :eid
            ORDER BY computed_at DESC
            LIMIT 1
            """
        ),
        {"eid": employee_id},
    ).mappings().fetchone()
    return dict(row) if row else None


def get_all_latest_risk_scores(db: Session) -> list[dict[str, Any]]:
    """Return the most recent risk score for every employee."""
    rows = db.execute(
        text(
            """
            SELECT DISTINCT ON (employee_id)
                   id, employee_id, score, level, components, recommendation, computed_at
            FROM ueba_risk_scores
            ORDER BY employee_id, computed_at DESC
            """
        )
    ).mappings().all()
    return [dict(r) for r in rows]


def delete_risk_scores_for_employee(db: Session, employee_id: str) -> None:
    db.execute(
        text("DELETE FROM ueba_risk_scores WHERE employee_id = :eid"), {"eid": employee_id}
    )
    db.commit()


# ---------------------------------------------------------------------------
# shared alerts table (read + UEBA-only write)
# ---------------------------------------------------------------------------


def insert_alert(db: Session, alert: Alert) -> int:
    """Insert one UEBA alert and return its id."""
    sql = text(
        """
        INSERT INTO alerts (employee_id, module, event_type, severity, risk_score,
                            timestamp, status, details)
        VALUES (:employee_id, :module, :event_type, :severity, :risk_score,
                :timestamp, :status, CAST(:details AS jsonb))
        RETURNING id
        """
    )
    row = db.execute(
        sql,
        {
            "employee_id": alert.employee_id,
            "module": alert.module,
            "event_type": alert.event_type,
            "severity": alert.severity,
            "risk_score": alert.risk_score,
            "timestamp": alert.timestamp,
            "status": alert.status,
            "details": json.dumps(alert.details),
        },
    ).fetchone()
    db.commit()
    return row[0]  # type: ignore[index]


def alert_exists_in_window(
    db: Session,
    employee_id: str,
    event_type: str,
    window_hours: int = DEDUP_WINDOW_HOURS,
) -> bool:
    """Return True if a UEBA alert of the same type already exists within the dedup window."""
    cutoff = datetime.utcnow() - timedelta(hours=window_hours)
    row = db.execute(
        text(
            """
            SELECT 1 FROM alerts
            WHERE employee_id = :eid
              AND module       = 'ueba'
              AND event_type   = :et
              AND timestamp   >= :cutoff
            LIMIT 1
            """
        ),
        {"eid": employee_id, "et": event_type, "cutoff": cutoff},
    ).fetchone()
    return row is not None


def get_ueba_alerts(
    db: Session,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    employee_id: Optional[str] = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Return UEBA alerts with optional filters."""
    where = "WHERE module = 'ueba'"
    params: dict[str, Any] = {}
    if severity:
        where += " AND severity = :severity"
        params["severity"] = severity
    if status:
        where += " AND status = :status"
        params["status"] = status
    if employee_id:
        where += " AND employee_id = :eid"
        params["eid"] = employee_id
    rows = db.execute(
        text(f"SELECT * FROM alerts {where} ORDER BY timestamp DESC LIMIT :limit"),
        {**params, "limit": limit},
    ).mappings().all()
    return [dict(r) for r in rows]


def get_cross_module_alerts(
    db: Session,
    employee_id: str,
    window_hours: int,
    exclude_module: str = "ueba",
) -> list[dict[str, Any]]:
    """Return alerts from other modules for correlation analysis."""
    cutoff = datetime.utcnow() - timedelta(hours=window_hours)
    rows = db.execute(
        text(
            """
            SELECT * FROM alerts
            WHERE employee_id = :eid
              AND module      != :excl
              AND timestamp   >= :cutoff
            ORDER BY timestamp DESC
            """
        ),
        {"eid": employee_id, "excl": exclude_module, "cutoff": cutoff},
    ).mappings().all()
    return [dict(r) for r in rows]


def update_alert_status(db: Session, alert_id: int, status: str) -> bool:
    """Update the status of a UEBA-owned alert. Returns False if not found."""
    result = db.execute(
        text(
            """
            UPDATE alerts SET status = :status
            WHERE id = :id AND module = 'ueba'
            RETURNING id
            """
        ),
        {"id": alert_id, "status": status},
    ).fetchone()
    db.commit()
    return result is not None


def get_alert_by_id(db: Session, alert_id: int) -> Optional[dict[str, Any]]:
    row = db.execute(
        text("SELECT * FROM alerts WHERE id = :id"), {"id": alert_id}
    ).mappings().fetchone()
    return dict(row) if row else None


def delete_ueba_alerts_for_employee(db: Session, employee_id: str) -> None:
    """Remove UEBA-owned alerts for an employee (used for demo reset)."""
    db.execute(
        text("DELETE FROM alerts WHERE employee_id = :eid AND module = 'ueba'"),
        {"eid": employee_id},
    )
    db.commit()


def merge_correlation_into_existing_alert(
    db: Session,
    employee_id: str,
    event_type: str,
    new_alert_ids: list[int],
    narrative: str = "",
    window_hours: int = DEDUP_WINDOW_HOURS,
) -> Optional[int]:
    """
    Dedup companion: when alert emission was suppressed by the dedup window,
    merge the freshly correlated cross-module alert ids (e.g. DLP ids) into the
    details of the existing UEBA-owned alert.

    Only rows with module = 'ueba' are ever touched.  Returns the alert id or None.
    """
    cutoff = datetime.utcnow() - timedelta(hours=window_hours)
    row = db.execute(
        text(
            """
            SELECT id, details FROM alerts
            WHERE employee_id = :eid
              AND module       = 'ueba'
              AND event_type   = :et
              AND timestamp   >= :cutoff
            ORDER BY timestamp DESC
            LIMIT 1
            """
        ),
        {"eid": employee_id, "et": event_type, "cutoff": cutoff},
    ).mappings().fetchone()
    if row is None:
        return None

    details: dict = dict(row["details"] or {})
    existing_ids = set(details.get("correlated_alert_ids") or [])
    merged = sorted(existing_ids | {i for i in new_alert_ids if i is not None})
    details["correlated_alert_ids"] = merged
    if narrative:
        details["correlation_narrative"] = narrative

    db.execute(
        text(
            """
            UPDATE alerts SET details = CAST(:details AS jsonb)
            WHERE id = :id AND module = 'ueba'
            RETURNING id
            """
        ),
        {"id": row["id"], "details": json.dumps(details)},
    )
    db.commit()
    logger.debug(
        "Merged correlated alert ids %s into UEBA alert %d", merged, row["id"]
    )
    return row["id"]
