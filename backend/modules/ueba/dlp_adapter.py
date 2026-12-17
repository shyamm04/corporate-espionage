"""
DLP → UEBA Adapter

Reads DLP alerts from the shared `alerts` table (module = 'dlp').
Falls back to GET /dlp/alerts over HTTP if the table is empty.

Design rules
------------
- UEBA only reads DLP data.  It never writes to DLP-owned rows.
- A DLP outage must never crash UEBA; contribution becomes 0 and
  `dlp_status = "unavailable"` is returned.
- Double-counting guard: DLP bulk_download + UEBA bulk_download share one
  combined cap (see config.py DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP).

Event-type mapping  (DLP → UEBA shared vocabulary)
-----------------------------------------------------
  external_transfer  → external_upload
  bulk_download      → bulk_download
  unauthorized_access → sensitive_file_access
  *                  → policy_violation  (catch-all)

Severity mapping
----------------
  DLP uses "critical" (not in UEBA contract) → mapped to "high"
  low / medium / high pass through unchanged.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from modules.ueba.config import (
    CORRELATION_WINDOW_HOURS,
    DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP,
    DLP_CONTRIBUTION_MAX,
    DLP_HTTP_TIMEOUT,
    DLP_HTTP_URL,
    DLP_HTTP_RETRIES,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Event-type mapping
# ---------------------------------------------------------------------------

_EVENT_TYPE_MAP: dict[str, str] = {
    "external_transfer": "external_upload",
    "bulk_download": "bulk_download",
    "unauthorized_access": "sensitive_file_access",
    "normal_access": "policy_violation",
}

_SEVERITY_MAP: dict[str, str] = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "high",          # DLP uses critical; UEBA contract caps at high
}

# ---------------------------------------------------------------------------
# Shared Pydantic Alert model — imported lazily to avoid circular imports
# ---------------------------------------------------------------------------


def _make_alert(raw: dict) -> Optional[dict]:
    """
    Normalise a raw DLP row into the shared Alert shape.
    Returns None (with a warning) if validation fails.
    """
    try:
        from modules.ueba.schemas import Alert

        event_type = raw.get("event_type", "")
        mapped_event = _EVENT_TYPE_MAP.get(event_type, "policy_violation")

        severity_raw = (raw.get("severity") or "low")
        # severity may be a string from DB enum or already a plain string
        severity_str = severity_raw if isinstance(severity_raw, str) else str(severity_raw)
        severity = _SEVERITY_MAP.get(severity_str.lower(), "low")

        # risk_score: DLP stores float; UEBA contract is int 0-100
        raw_score = raw.get("risk_score") or 0
        risk_score = max(0, min(100, int(round(float(raw_score)))))

        # timestamp — convert to naive ISO-8601 UTC (drop timezone info)
        ts = raw.get("timestamp")
        if ts is None:
            ts_dt = datetime.utcnow()
        elif isinstance(ts, str):
            ts_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        elif isinstance(ts, datetime):
            ts_dt = ts
        else:
            ts_dt = datetime.utcnow()

        # Strip timezone
        if getattr(ts_dt, "tzinfo", None) is not None:
            ts_dt = ts_dt.replace(tzinfo=None)

        # Keep original DLP id and raw severity in details
        dlp_alert_id = raw.get("id")
        details = dict(raw.get("details") or {})
        if dlp_alert_id is not None:
            details["dlp_alert_id"] = dlp_alert_id
        details["dlp_severity"] = severity_str.lower()

        alert = Alert(
            employee_id=raw["employee_id"],
            module="dlp",
            event_type=mapped_event,
            severity=severity,
            risk_score=risk_score,
            timestamp=ts_dt,
            status="open",
            details=details,
        )
        return alert.model_dump()
    except Exception as exc:
        logger.warning("DLP record normalisation failed — skipping: %s | raw=%s", exc, raw)
        return None


# ---------------------------------------------------------------------------
# DB reader (primary path)
# ---------------------------------------------------------------------------


def _read_dlp_alerts_from_db(
    db,
    employee_id: str,
    window_hours: int,
) -> tuple[list[dict], bool]:
    """
    Read DLP alerts for an employee.

    Checks both tables:
    1. `security_alerts` — where Vishnu's DLP actually writes (via SQLAlchemy ORM).
    2. `alerts` — the shared table UEBA writes to.  Some deployments may bridge both.

    Returns (rows, db_ok).  db_ok is False only when the DB itself is unreadable
    (e.g. table missing / connection error) — an empty result is still db_ok=True,
    which prevents a per-employee HTTP fallback storm during pipeline runs.
    """
    from sqlalchemy import text

    cutoff = datetime.utcnow() - timedelta(hours=window_hours)
    rows: list[dict] = []
    errors = 0

    # Primary: Vishnu's security_alerts table
    try:
        result = db.execute(
            text(
                """
                SELECT id, employee_id, module, event_type,
                       severity::text AS severity, risk_score,
                       timestamp, status::text AS status,
                       details
                FROM security_alerts
                WHERE employee_id = :eid
                  AND module       = 'dlp'
                  AND timestamp   >= :cutoff
                ORDER BY timestamp DESC
                """
            ),
            {"eid": employee_id, "cutoff": cutoff},
        ).mappings().all()
        rows.extend([dict(r) for r in result])
    except Exception as exc:
        errors += 1
        logger.warning("security_alerts read failed: %s", exc)

    # Secondary: shared alerts table (future-proofing)
    try:
        result2 = db.execute(
            text(
                """
                SELECT * FROM alerts
                WHERE employee_id = :eid
                  AND module       = 'dlp'
                  AND timestamp   >= :cutoff
                ORDER BY timestamp DESC
                """
            ),
            {"eid": employee_id, "cutoff": cutoff},
        ).mappings().all()
        # Dedup by id (avoid double-counting if ever bridged)
        existing_ids = {r["id"] for r in rows}
        rows.extend([dict(r) for r in result2 if r["id"] not in existing_ids])
    except Exception as exc:
        errors += 1
        logger.warning("shared alerts read for DLP failed: %s", exc)

    return rows, errors < 2


# ---------------------------------------------------------------------------
# HTTP fallback reader
# ---------------------------------------------------------------------------


def _read_dlp_alerts_from_http(employee_id: str) -> list[dict]:
    """
    GET /dlp/alerts over HTTP as fallback.
    Returns raw rows as dicts.  Silently returns [] on any error.
    """
    try:
        import httpx
    except ImportError:
        logger.warning("httpx not installed — HTTP DLP fallback unavailable")
        return []

    for attempt in range(1, DLP_HTTP_RETRIES + 1):
        try:
            resp = httpx.get(
                f"{DLP_HTTP_URL}/dlp/alerts",
                timeout=DLP_HTTP_TIMEOUT,
            )
            resp.raise_for_status()
            all_alerts: list[dict] = resp.json()
            # Filter by employee and module
            return [
                a for a in all_alerts
                if a.get("employee_id") == employee_id
                and a.get("module") == "dlp"
            ]
        except Exception as exc:
            logger.warning("DLP HTTP fallback attempt %d/%d failed: %s", attempt, DLP_HTTP_RETRIES, exc)

    return []


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def get_dlp_alerts(
    db,
    employee_id: str,
    window_hours: int = CORRELATION_WINDOW_HOURS,
) -> tuple[list[dict], str]:
    """
    Return normalised DLP alerts for one employee.

    Returns
    -------
    (alerts, source)
        alerts  — list of normalised alert dicts (may be empty)
        source  — "db", "http", or "unavailable"
    """
    # Primary: shared DB tables.  An empty result is a valid "no DLP alerts"
    # outcome — HTTP fallback is used ONLY when the DB read itself failed.
    raw, db_ok = _read_dlp_alerts_from_db(db, employee_id, window_hours)

    if db_ok:
        normalised = [n for n in (_make_alert(r) for r in raw) if n is not None]
        return normalised, "db"

    # Fallback: HTTP (DB unreadable)
    logger.warning("DLP DB read failed for %s — trying HTTP fallback", employee_id)
    raw_http = _read_dlp_alerts_from_http(employee_id)
    if raw_http:
        normalised = [n for n in (_make_alert(r) for r in raw_http) if n is not None]
        return normalised, "http"

    return [], "unavailable"


# ---------------------------------------------------------------------------
# Scoring contribution
# ---------------------------------------------------------------------------

_SEVERITY_SCORE = {"low": 0.5, "medium": 0.75, "high": 1.0}

# Severity ladder for DLP's share of the multi-module correlation component:
# a single critical DLP confirmation contributes 17 points (75 → 92 demo target),
# additional DLP alerts add +4 each, capped at DLP_CONTRIBUTION_MAX (25).
_DLP_SEVERITY_POINTS = {"low": 6, "medium": 10, "high": 14, "critical": 17}
_DLP_PER_EXTRA_ALERT: int = 4


def compute_dlp_contribution(
    dlp_alerts: list[dict],
    ueba_bulk_download_points: float = 0.0,
) -> tuple[float, str, list[dict]]:
    """
    Compute the DLP contribution to the UEBA multi-module correlation component.

    Returns
    -------
    (points, narrative, alert_ids_used)
        points          — 0 to DLP_CONTRIBUTION_MAX, respecting double-count cap
        narrative       — human-readable explanation
        alert_ids_used  — the DLP alert dicts used (for the UI timeline)
    """
    if not dlp_alerts:
        return 0.0, "No DLP alerts in the analysis window.", []

    # Base points from the highest-severity alert (raw DLP severity kept in
    # details.dlp_severity; mapped contract severity otherwise), plus a small
    # increment for each additional DLP alert in the window.
    def raw_sev(a: dict) -> str:
        return (a.get("details") or {}).get("dlp_severity") or a.get("severity", "low")

    top_points = max(_DLP_SEVERITY_POINTS.get(raw_sev(a), 6) for a in dlp_alerts)
    base_points = top_points + _DLP_PER_EXTRA_ALERT * (len(dlp_alerts) - 1)

    # Double-counting guard: if UEBA already scored bulk_download, cap joint contribution
    has_bulk = any(a.get("event_type") == "bulk_download" for a in dlp_alerts)
    if has_bulk and ueba_bulk_download_points > 0:
        cap = DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP
        base_points = min(base_points, max(0.0, cap - ueba_bulk_download_points))
        logger.debug(
            "Double-count guard: UEBA bulk=%.1f, DLP capped to %.1f (joint cap=%d)",
            ueba_bulk_download_points, base_points, cap,
        )

    points = round(min(base_points, DLP_CONTRIBUTION_MAX), 2)

    # Build narrative
    event_types = list({a.get("event_type", "unknown") for a in dlp_alerts})
    max_sev = max(dlp_alerts, key=lambda a: _SEVERITY_SCORE.get(a.get("severity", "low"), 0))
    narrative = (
        f"DLP raised {len(dlp_alerts)} alert(s) in the analysis window "
        f"(events: {', '.join(event_types)}; highest severity: {max_sev.get('severity', 'unknown')}). "
    )
    if has_bulk and ueba_bulk_download_points > 0:
        narrative += "Double-count cap applied (DLP bulk_download + UEBA bulk_download). "

    # Include DLP alert IDs for cross-linking
    ids = [a.get("details", {}).get("dlp_alert_id") for a in dlp_alerts]
    ids = [i for i in ids if i is not None]
    if ids:
        narrative += f"DLP alert IDs: {ids}."

    return points, narrative, dlp_alerts


# ---------------------------------------------------------------------------
# Employee detail enrichment
# ---------------------------------------------------------------------------


def enrich_employee_detail_with_dlp(
    employee_detail: dict,
    db,
    window_hours: int = CORRELATION_WINDOW_HOURS,
) -> dict:
    """
    Add `dlp_alerts` and `dlp_status` to an existing employee detail dict.
    Each alert gets an `explain_url` pointing to /dlp/explain/{id}.
    """
    employee_id = employee_detail.get("employee_id", "")
    alerts, source = get_dlp_alerts(db, employee_id, window_hours)

    # Attach explain_url for each alert
    enriched_alerts = []
    for a in alerts:
        a_copy = dict(a)
        dlp_id = a_copy.get("details", {}).get("dlp_alert_id")
        if dlp_id is not None:
            a_copy["id"] = dlp_id
            a_copy["explain_url"] = f"/dlp/explain/{dlp_id}"
        enriched_alerts.append(a_copy)

    employee_detail = dict(employee_detail)
    employee_detail["dlp_alerts"] = enriched_alerts
    employee_detail["dlp_status"] = source if alerts else ("unavailable" if source == "unavailable" else "no_alerts")
    return employee_detail
