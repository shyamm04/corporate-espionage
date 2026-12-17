"""
Cross-module alert correlation for UEBA.

Reads alerts from DLP, Email Threat and Network IDS modules from the shared
alerts table.  Scores how many distinct modules raised alerts in the
configured window and what their severity was.

Never writes to rows owned by other modules.

When UEBA_USE_MOCK_ALERTS=true, a seeded mock alert set is returned
so this module can be demo'd without the other three modules running.
"""

from __future__ import annotations

import logging
import random
from datetime import datetime, timedelta
from typing import Optional

from modules.ueba.config import (
    CORR_POINTS_ONE,
    CORR_POINTS_TWO,
    CORR_POINTS_THREE,
    CORRELATION_WINDOW_HOURS,
    USE_MOCK_ALERTS,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Severity weights
# ---------------------------------------------------------------------------

SEVERITY_WEIGHT = {"low": 0.5, "medium": 0.75, "high": 1.0}

# Points table: distinct module count → base points
_MODULE_BASE_POINTS = {1: CORR_POINTS_ONE, 2: CORR_POINTS_TWO, 3: CORR_POINTS_THREE}


# ---------------------------------------------------------------------------
# Mock alerts (for solo testing / demo without other modules)
# ---------------------------------------------------------------------------


def _mock_alerts_for_employee(employee_id: str) -> list[dict]:
    """
    Return seeded mock alerts from the other three modules.
    Only used when UEBA_USE_MOCK_ALERTS=true.
    """
    rng = random.Random(42 + hash(employee_id) % 1000)
    if employee_id != "EMP104":
        # Most employees have no correlated alerts in the mock
        if rng.random() > 0.15:
            return []

    now = datetime.utcnow()
    alerts = []
    if employee_id == "EMP104":
        alerts = [
            {
                "id": -1,
                "employee_id": employee_id,
                "module": "dlp",
                "event_type": "bulk_data_exfiltration",
                "severity": "high",
                "risk_score": 90,
                "timestamp": now - timedelta(hours=1),
                "status": "open",
                "details": {"files": 150, "destination": "external_drive"},
            },
            {
                "id": -2,
                "employee_id": employee_id,
                "module": "network_ids",
                "event_type": "off_hours_access",
                "severity": "high",
                "risk_score": 80,
                "timestamp": now - timedelta(hours=2),
                "status": "open",
                "details": {"protocol": "SFTP", "bytes": 2_000_000},
            },
            {
                "id": -3,
                "employee_id": employee_id,
                "module": "email_threat",
                "event_type": "suspicious_attachment",
                "severity": "medium",
                "risk_score": 65,
                "timestamp": now - timedelta(hours=3),
                "status": "open",
                "details": {"recipient": "external@example.com"},
            },
        ]
    return alerts


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def _severity_adjusted_points(alerts: list[dict]) -> float:
    """
    Compute correlation points from a list of cross-module alerts.

    Rules:
    - Count distinct modules
    - Adjust upward if high-severity alerts are present
    - Cap at WEIGHT_MULTI_MODULE (25 points)
    """
    if not alerts:
        return 0.0

    modules = {a["module"] for a in alerts}
    n_distinct = min(len(modules), 3)
    base = _MODULE_BASE_POINTS.get(n_distinct, CORR_POINTS_THREE)

    # Severity adjustment: average severity weight across alerts
    avg_sev = sum(SEVERITY_WEIGHT.get(a.get("severity", "low"), 0.5)
                  for a in alerts) / len(alerts)
    points = base * avg_sev * (1.0 + 0.2 * (avg_sev - 0.5))  # slight boost for high sev

    return round(min(points, CORR_POINTS_THREE), 2)


def _build_narrative(alerts: list[dict], window_hours: int) -> str:
    """Build a human-readable narrative from correlated alerts."""
    if not alerts:
        return "No correlated alerts from other modules in the analysis window."

    module_events: dict[str, list[str]] = {}
    for a in alerts:
        mod = a["module"].upper().replace("_", " ")
        evt = a.get("event_type", "unknown").replace("_", " ")
        module_events.setdefault(mod, []).append(evt)

    parts = []
    for mod, events in module_events.items():
        parts.append(f"{mod} flagged: {', '.join(set(events))}")

    narrative = "; ".join(parts) + f" — all within the last {window_hours}h."
    return narrative


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def get_correlation_input(
    db,
    employee_id: str,
    window_hours: int = CORRELATION_WINDOW_HOURS,
) -> list[dict]:
    """
    Return cross-module alerts for an employee from the shared alerts table.

    Falls back to mock alerts when USE_MOCK_ALERTS is True or when no DB
    connection is provided.
    """
    if USE_MOCK_ALERTS or db is None:
        logger.debug("Using mock alerts for %s (UEBA_USE_MOCK_ALERTS=%s)", employee_id, USE_MOCK_ALERTS)
        return _mock_alerts_for_employee(employee_id)

    try:
        from modules.ueba.repository import get_cross_module_alerts
        alerts = get_cross_module_alerts(db, employee_id, window_hours)
        logger.debug("Fetched %d cross-module alerts for %s", len(alerts), employee_id)
        return alerts
    except Exception as exc:
        logger.warning("Cross-module alert query failed (%s) — returning empty", exc)
        return []


def compute_correlation(
    db,
    employee_id: str,
    window_hours: int = CORRELATION_WINDOW_HOURS,
    ueba_bulk_download_points: float = 0.0,
) -> tuple[float, str, list[dict]]:
    """
    Compute the multi-module correlation component.

    Now also pulls live DLP alerts via the DLP adapter and merges them with
    alerts from other modules found in the shared alerts table.

    Parameters
    ----------
    ueba_bulk_download_points:
        The bulk_download score already allocated by UEBA (passed in from
        risk_scoring to enforce the double-count guard).

    Returns
    -------
    (points, narrative, raw_alerts)
    points      — 0–25, contribution to the multi-module component
    narrative   — human-readable explanation
    raw_alerts  — the underlying alerts (for the UI timeline)
    """
    # 1. Existing cross-module alerts from the shared table (email, network, etc.)
    table_alerts = get_correlation_input(db, employee_id, window_hours)

    # 2. DLP alerts — use adapter (reads from shared alerts table or HTTP)
    dlp_alerts: list[dict] = []
    dlp_points = 0.0
    dlp_narrative = ""
    try:
        from modules.ueba.dlp_adapter import compute_dlp_contribution, get_dlp_alerts
        raw_dlp, _source = get_dlp_alerts(db, employee_id, window_hours)
        # Surface the DLP row id at the top level so downstream consumers
        # (alert details, UI timeline) can use a.get("id") uniformly.
        for _a in raw_dlp:
            _a["id"] = (_a.get("details") or {}).get("dlp_alert_id")
        dlp_points, dlp_narrative, dlp_alerts = compute_dlp_contribution(
            raw_dlp, ueba_bulk_download_points=ueba_bulk_download_points
        )
    except Exception as exc:
        logger.warning("DLP adapter error (%s) — DLP contribution = 0", exc)

    # 3. Merge: exclude DLP rows already in table_alerts (avoid double-counting)
    table_non_dlp = [a for a in table_alerts if a.get("module") != "dlp"]
    all_alerts = table_non_dlp + dlp_alerts

    # 4. Points: sum of non-DLP severity-adjusted + DLP contribution (capped)
    non_dlp_points = _severity_adjusted_points(table_non_dlp)
    total_points = round(min(non_dlp_points + dlp_points, CORR_POINTS_THREE), 2)

    # 5. Narrative
    base_narrative = _build_narrative(table_non_dlp, window_hours) if table_non_dlp else ""
    if dlp_narrative and dlp_points > 0:
        narrative = (base_narrative + " " + dlp_narrative).strip()
    elif base_narrative:
        narrative = base_narrative
    else:
        narrative = "No correlated alerts from other modules in the analysis window."

    return total_points, narrative, all_alerts
