"""
UEBA service layer — orchestrates the full pipeline.

Pipeline per employee:
  1. Fetch activity history from ueba_activity
  2. Compute / fetch baselines (rolling 30-day)
  3. Build feature matrix, train / load Isolation Forest
  4. For each employee's most recent day:
     a. Compute metric flags (z-scores)
     b. Run Isolation Forest anomaly score
     c. Query cross-module alerts (correlation)
     d. Compute explainable risk score
     e. Persist risk score to ueba_risk_scores
     f. If medium/high, emit dedup-checked alert to alerts table
"""

from __future__ import annotations

import logging
import time
from datetime import date, datetime
from typing import Optional

from sqlalchemy.orm import Session

from modules.ueba import anomaly as anomaly_mod
from modules.ueba import correlation as corr_mod
from modules.ueba import risk_scoring as rs_mod
from modules.ueba.baseline import (
    build_baselines_from_records,
    build_global_baseline,
    records_to_baseline_db_objects,
)
from modules.ueba.config import DEDUP_WINDOW_HOURS
from modules.ueba.repository import (
    alert_exists_in_window,
    delete_activity_for_employee,
    delete_risk_scores_for_employee,
    delete_ueba_alerts_for_employee,
    get_activity,
    get_all_employee_ids,
    get_all_latest_risk_scores,
    get_baseline,
    get_global_baseline,
    get_latest_risk_score,
    get_ueba_alerts,
    init_ueba_tables,
    insert_alert,
    upsert_activity,
    upsert_baseline,
    upsert_risk_score,
)
from modules.ueba.schemas import Alert, EmployeeRisk, RunPipelineResponse

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------


def initialise(db: Session) -> None:
    """Create tables and load synthetic data if the activity table is empty."""
    init_ueba_tables(db)
    ids = get_all_employee_ids(db)
    if not ids:
        logger.info("No activity data found — loading synthetic data")
        load_synthetic_data(db)
    else:
        logger.info("Activity data already present (%d employees)", len(ids))


def load_synthetic_data(db: Session) -> None:
    """Generate and persist synthetic activity data."""
    from modules.ueba.data_generator import generate_all_activity

    records = generate_all_activity()
    upsert_activity(db, records)
    logger.info("Synthetic data loaded: %d records", len(records))


# ---------------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------------


def run_pipeline(db: Session) -> RunPipelineResponse:
    """
    Run the complete UEBA pipeline for all employees.

    Returns a summary of what was processed and emitted.
    """
    t0 = time.perf_counter()

    employee_ids = get_all_employee_ids(db)
    if not employee_ids:
        logger.warning("No employees found in ueba_activity — pipeline aborted")
        return RunPipelineResponse(
            employees_processed=0, alerts_emitted=0,
            high_risk=0, medium_risk=0, low_risk=0,
            duration_seconds=0.0,
        )

    # Fetch all activity once and build baselines
    all_records: list[dict] = []
    for eid in employee_ids:
        all_records.extend(get_activity(db, eid))

    logger.info("Pipeline: %d employees, %d activity rows", len(employee_ids), len(all_records))

    today = date.today()
    employee_baselines = build_baselines_from_records(all_records, target_date=today)
    global_bl = build_global_baseline(all_records, target_date=today)

    # Persist baselines to DB
    for eid, bl in employee_baselines.items():
        if bl:
            db_records = records_to_baseline_db_objects(eid, bl)
            upsert_baseline(db, db_records)

    # Build & train (or load) Isolation Forest
    model = anomaly_mod.load_model()
    if model is None:
        feature_matrix = anomaly_mod.build_feature_matrix(
            all_records, employee_baselines, global_bl
        )
        model = anomaly_mod.train_model(feature_matrix)
        anomaly_mod.save_model(model)

    # Score each employee
    alerts_emitted = 0
    counts = {"high": 0, "medium": 0, "low": 0}

    for eid in employee_ids:
        emp_records = [r for r in all_records if r["employee_id"] == eid]
        if not emp_records:
            continue

        # Most recent day
        emp_records_sorted = sorted(emp_records, key=lambda r: str(r["date"]))
        today_record = emp_records_sorted[-1]

        risk, alert_id = _score_and_emit(
            db, eid, today_record, employee_baselines, global_bl, model
        )
        counts[risk.level] += 1
        if alert_id:
            alerts_emitted += 1

    duration = time.perf_counter() - t0
    logger.info(
        "Pipeline complete in %.2fs — high=%d, medium=%d, low=%d, alerts=%d",
        duration, counts["high"], counts["medium"], counts["low"], alerts_emitted,
    )

    return RunPipelineResponse(
        employees_processed=len(employee_ids),
        alerts_emitted=alerts_emitted,
        high_risk=counts["high"],
        medium_risk=counts["medium"],
        low_risk=counts["low"],
        duration_seconds=round(duration, 3),
    )


def _score_and_emit(
    db: Session,
    employee_id: str,
    today_record: dict,
    employee_baselines: dict,
    global_bl: dict,
    model,
) -> tuple[EmployeeRisk, Optional[int]]:
    """Score one employee and emit an alert if warranted.  Returns (risk, alert_id)."""

    # Use personal baseline if available, else global
    low_confidence = employee_id not in employee_baselines or not employee_baselines[employee_id]
    effective_bl = {employee_id: employee_baselines.get(employee_id, global_bl)} if not low_confidence \
        else {employee_id: global_bl}

    metric_flags = anomaly_mod.compute_metric_flags(
        today_record, effective_bl, global_bl
    )

    # Pre-compute UEBA bulk_download points so the DLP adapter can apply the
    # double-count guard before we assemble the final score.
    from modules.ueba import risk_scoring as _rs_tmp
    _bd_points, _ = _rs_tmp.score_bulk_download(metric_flags)

    corr_points, narrative, raw_alerts = corr_mod.compute_correlation(
        db, employee_id, ueba_bulk_download_points=_bd_points
    )

    risk = rs_mod.compute_risk_score(
        employee_id=employee_id,
        record=today_record,
        metric_flags=metric_flags,
        correlation_points=corr_points,
        correlation_narrative=narrative,
        low_confidence=low_confidence,
    )
    upsert_risk_score(db, risk)

    alert_id: Optional[int] = None
    if risk.level in ("medium", "high"):
        alert_id = _emit_alert(db, risk, metric_flags, raw_alerts, narrative)

    return risk, alert_id


def _emit_alert(
    db: Session,
    risk: EmployeeRisk,
    metric_flags: dict,
    raw_alerts: list[dict],
    correlation_narrative: str = "",
) -> Optional[int]:
    """Emit a UEBA alert (deduplication: one per employee per event_type per DEDUP window)."""

    event_type = "insider_threat_risk" if risk.level == "high" else "unusual_file_access"
    correlated_ids = [a.get("id") for a in raw_alerts if a.get("id") is not None]

    if alert_exists_in_window(db, risk.employee_id, event_type, DEDUP_WINDOW_HOURS):
        logger.debug("Dedup: alert already exists for %s/%s", risk.employee_id, event_type)
        # Merge any newly correlated cross-module ids (e.g. DLP) into the
        # existing UEBA-owned alert so the linkage is never lost.
        from modules.ueba.repository import merge_correlation_into_existing_alert
        return merge_correlation_into_existing_alert(
            db, risk.employee_id, event_type, correlated_ids, correlation_narrative
        )

    details = {
        "components": [c.model_dump() for c in risk.components],
        "metric_flags": metric_flags,
        "correlated_alert_ids": correlated_ids,
        "correlation_narrative": correlation_narrative,
        "recommendation": risk.recommendation,
        "low_confidence": risk.low_confidence,
    }

    alert = Alert(
        employee_id=risk.employee_id,
        module="ueba",
        event_type=event_type,
        severity=risk.level,
        risk_score=risk.score,
        timestamp=datetime.utcnow(),
        status="open",
        details=details,
    )
    alert_id = insert_alert(db, alert)
    logger.info("Alert emitted: id=%d  %s  %s  score=%d", alert_id,
                risk.employee_id, risk.level, risk.score)
    return alert_id


# ---------------------------------------------------------------------------
# Single-employee scoring (used by /simulate endpoint)
# ---------------------------------------------------------------------------


def score_employee(db: Session, employee_id: str) -> Optional[EmployeeRisk]:
    """
    Re-score a single employee using their current activity and baselines.
    Loads the global baselines from DB if available.
    """
    all_records_for_emp = get_activity(db, employee_id)
    if not all_records_for_emp:
        logger.warning("No activity for %s", employee_id)
        return None

    all_records = []
    for eid in get_all_employee_ids(db):
        all_records.extend(get_activity(db, eid))

    today = date.today()
    employee_baselines = build_baselines_from_records(all_records, target_date=today)
    global_bl = build_global_baseline(all_records, target_date=today)

    model = anomaly_mod.load_model()
    if model is None:
        feature_matrix = anomaly_mod.build_feature_matrix(
            all_records, employee_baselines, global_bl
        )
        model = anomaly_mod.train_model(feature_matrix)
        anomaly_mod.save_model(model)

    emp_records_sorted = sorted(all_records_for_emp, key=lambda r: str(r["date"]))
    today_record = emp_records_sorted[-1]

    risk, _ = _score_and_emit(db, employee_id, today_record,
                               employee_baselines, global_bl, model)
    return risk


# ---------------------------------------------------------------------------
# Demo simulation
# ---------------------------------------------------------------------------


def inject_hero_anomaly(db: Session, employee_id: str = "EMP104") -> EmployeeRisk:
    """
    Inject the demo anomaly day for an employee and re-score.
    Removes any existing today-record first so the anomaly is fresh.
    """
    from modules.ueba.data_generator import generate_hero_anomaly

    # Remove today's record so the anomaly replaces it
    today_str = str(date.today())
    # Only delete today's row
    from sqlalchemy import text
    db.execute(
        text(
            "DELETE FROM ueba_activity WHERE employee_id = :eid AND date = :d"
        ),
        {"eid": employee_id, "d": today_str},
    )
    db.commit()

    anomaly_record = generate_hero_anomaly(end_date=date.today())
    upsert_activity(db, [anomaly_record])

    # Clear cached risk scores so a fresh one is computed
    delete_risk_scores_for_employee(db, employee_id)
    delete_ueba_alerts_for_employee(db, employee_id)

    # Retrain model with new data
    all_ids = get_all_employee_ids(db)
    all_records = []
    for eid in all_ids:
        all_records.extend(get_activity(db, eid))

    today = date.today()
    employee_baselines = build_baselines_from_records(all_records, target_date=today)
    global_bl = build_global_baseline(all_records, target_date=today)

    # Force model retrain so the new anomaly is included
    feature_matrix = anomaly_mod.build_feature_matrix(
        all_records, employee_baselines, global_bl
    )
    model = anomaly_mod.train_model(feature_matrix)
    anomaly_mod.save_model(model)

    emp_records = get_activity(db, employee_id)
    emp_sorted = sorted(emp_records, key=lambda r: str(r["date"]))
    today_record = emp_sorted[-1]

    risk, _ = _score_and_emit(
        db, employee_id, today_record, employee_baselines, global_bl, model
    )
    logger.info(
        "Hero anomaly injected for %s — score=%d level=%s",
        employee_id, risk.score, risk.level,
    )
    return risk


def reset_demo(db: Session, employee_id: str = "EMP104") -> None:
    """
    Reset the demo: remove the anomaly day and restore normal data.
    """
    from modules.ueba.data_generator import generate_all_activity

    # Reload the full normal dataset for this employee
    normal_records = generate_all_activity(include_hero_anomaly=False)
    emp_records = [r for r in normal_records if r.employee_id == employee_id]

    # Remove all existing data for this employee and reload
    delete_activity_for_employee(db, employee_id)
    delete_risk_scores_for_employee(db, employee_id)
    delete_ueba_alerts_for_employee(db, employee_id)
    upsert_activity(db, emp_records)
    logger.info("Demo reset for %s", employee_id)


# ---------------------------------------------------------------------------
# Dashboard data helpers
# ---------------------------------------------------------------------------


def get_dashboard_summary(db: Session) -> dict:
    """Aggregate KPIs for the dashboard."""
    from modules.ueba.schemas import DashboardSummary

    scores = get_all_latest_risk_scores(db)
    high = sum(1 for s in scores if s["level"] == "high")
    medium = sum(1 for s in scores if s["level"] == "medium")
    low = sum(1 for s in scores if s["level"] == "low")

    alerts = get_ueba_alerts(db, status="open")
    pending = len([a for a in alerts if a["status"] == "investigating"])
    unusual = high + medium

    return DashboardSummary(
        employees_monitored=len(get_all_employee_ids(db)),
        high_risk_count=high,
        medium_risk_count=medium,
        low_risk_count=low,
        unusual_activity_count=unusual,
        pending_investigations=pending,
        risk_distribution={"high": high, "medium": medium, "low": low},
    ).model_dump()


def get_employee_list(db: Session) -> list[dict]:
    """Return the compact employee list for the risk table."""
    from modules.ueba.schemas import EmployeeListItem

    scores = get_all_latest_risk_scores(db)
    result = []
    for s in scores:
        import json
        activity = get_activity(db, s["employee_id"])
        last_act = max((r["date"] for r in activity), default=None)
        result.append(
            EmployeeListItem(
                employee_id=s["employee_id"],
                score=s["score"],
                level=s["level"],
                status="investigating" if s["level"] == "high" else "monitoring"
                if s["level"] == "medium" else "normal",
                last_activity=str(last_act) if last_act else None,
                recommendation=s["recommendation"],
            ).model_dump()
        )
    # Sort by score descending
    result.sort(key=lambda x: x["score"], reverse=True)
    return result


def get_employee_detail(db: Session, employee_id: str) -> Optional[dict]:
    """Return full employee detail for the dashboard drawer."""
    from modules.ueba.schemas import EmployeeDetail

    activity = get_activity(db, employee_id)
    if not activity:
        return None

    risk_row = get_latest_risk_score(db, employee_id)
    baselines = get_baseline(db, employee_id)
    corr_alerts = []
    try:
        from modules.ueba.repository import get_cross_module_alerts
        from modules.ueba.config import CORRELATION_WINDOW_HOURS
        corr_alerts = get_cross_module_alerts(db, employee_id, CORRELATION_WINDOW_HOURS)
    except Exception:
        pass

    # Build EmployeeRisk from stored DB row
    emp_risk = None
    if risk_row:
        import json
        components_data = risk_row["components"]
        if isinstance(components_data, str):
            components_data = json.loads(components_data)
        from modules.ueba.schemas import RiskComponent
        emp_risk = EmployeeRisk(
            employee_id=employee_id,
            score=risk_row["score"],
            level=risk_row["level"],
            components=[RiskComponent(**c) for c in components_data],
            recommendation=risk_row["recommendation"],
            computed_at=risk_row["computed_at"],
        )

    activity_sorted = sorted(activity, key=lambda r: str(r["date"]))
    today_act = activity_sorted[-1] if activity_sorted else None
    history = activity_sorted[:-1] if len(activity_sorted) > 1 else activity_sorted

    base_detail = EmployeeDetail(
        employee_id=employee_id,
        risk=emp_risk,
        activity_history=[dict(r) for r in history],
        today_activity=dict(today_act) if today_act else None,
        baselines={
            m: {k: v for k, v in vals.items() if isinstance(v, (int, float))}
            for m, vals in baselines.items()
        },
        correlated_alerts=corr_alerts,
    ).model_dump(mode="json")

    # Enrich with live DLP alerts and explain_url links
    try:
        from modules.ueba.dlp_adapter import enrich_employee_detail_with_dlp
        from modules.ueba.config import CORRELATION_WINDOW_HOURS
        base_detail = enrich_employee_detail_with_dlp(base_detail, db, CORRELATION_WINDOW_HOURS)
    except Exception as exc:
        logger.warning("DLP enrichment failed for %s: %s", employee_id, exc)
        base_detail.setdefault("dlp_alerts", [])
        base_detail.setdefault("dlp_status", "unavailable")

    return base_detail
