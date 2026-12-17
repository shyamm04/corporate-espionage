"""
Per-employee behavioural baseline computation.

For each employee and metric we maintain a rolling 30-day window
(excluding the day being scored) and compute mean, std, median and MAD.

robust_z() uses median/MAD so a single spike does not corrupt the baseline.

New employees with insufficient history fall back to the peer-group
(global) baseline and are flagged with low_confidence=True.
"""

from __future__ import annotations

import logging
from datetime import date, timedelta
from typing import Optional

import numpy as np

from modules.ueba.config import (
    BASELINE_WINDOW_DAYS,
    MAD_EPSILON,
    MIN_HISTORY_DAYS,
)
from modules.ueba.schemas import BaselineRecord

logger = logging.getLogger(__name__)

# Metrics we maintain baselines for
BASELINE_METRICS = [
    "files_accessed",
    "confidential_files_accessed",
    "downloads",
    "failed_logins",
    "login_hour",
    "device_count",
]


# ---------------------------------------------------------------------------
# Core statistics
# ---------------------------------------------------------------------------


def compute_mad(values: np.ndarray) -> float:
    """Median Absolute Deviation — robust measure of spread."""
    if len(values) == 0:
        return 0.0
    return float(np.median(np.abs(values - np.median(values))))


def compute_baseline_stats(values: np.ndarray) -> dict[str, float]:
    """Return mean, std, median and MAD for an array of values."""
    if len(values) == 0:
        return {"mean": 0.0, "std": 1.0, "median": 0.0, "mad": 1.0}
    return {
        "mean": float(np.mean(values)),
        "std": float(np.std(values, ddof=1)) if len(values) > 1 else 1.0,
        "median": float(np.median(values)),
        "mad": compute_mad(values) or MAD_EPSILON,
    }


def robust_z_score(value: float, stats: dict[str, float]) -> float:
    """
    Compute a robust z-score using median and MAD.

    z = (value - median) / (1.4826 × MAD)

    The constant 1.4826 makes the MAD-based scale consistent with the
    standard deviation for a Gaussian distribution.
    """
    scale = max(stats["mad"] * 1.4826, MAD_EPSILON)
    return (value - stats["median"]) / scale


# ---------------------------------------------------------------------------
# Baseline builders (work on plain Python dicts / lists)
# ---------------------------------------------------------------------------


def build_baselines_from_records(
    records: list[dict],
    target_date: Optional[date] = None,
) -> dict[str, dict[str, dict[str, float]]]:
    """
    Compute per-employee baselines from a list of activity record dicts.

    Parameters
    ----------
    records:
        List of dicts with keys matching ActivityRecord fields.
    target_date:
        The day being scored.  Records on or after this date are excluded.
        Defaults to max date in records + 1 day (i.e. excludes the last day).

    Returns
    -------
    dict mapping employee_id → metric → {mean, std, median, mad}
    """
    if not records:
        return {}

    # Group by employee
    by_emp: dict[str, list[dict]] = {}
    for r in records:
        by_emp.setdefault(r["employee_id"], []).append(r)

    if target_date is None:
        all_dates = [r["date"] if isinstance(r["date"], date)
                     else date.fromisoformat(str(r["date"])[:10])
                     for r in records]
        target_date = max(all_dates)  # exclude the latest day

    window_start = target_date - timedelta(days=BASELINE_WINDOW_DAYS)

    baselines: dict[str, dict[str, dict[str, float]]] = {}

    for eid, emp_records in by_emp.items():
        # Filter to the rolling window, excluding target_date and beyond
        window = [
            r for r in emp_records
            if _as_date(r["date"]) < target_date
            and _as_date(r["date"]) >= window_start
        ]

        if len(window) < MIN_HISTORY_DAYS:
            # Mark as low confidence — will be overridden at call site
            baselines[eid] = {}
            continue

        emp_baselines: dict[str, dict[str, float]] = {}
        for metric in BASELINE_METRICS:
            values = np.array([float(r.get(metric, 0) or 0) for r in window])
            emp_baselines[metric] = compute_baseline_stats(values)

        baselines[eid] = emp_baselines

    return baselines


def build_global_baseline(
    records: list[dict],
    target_date: Optional[date] = None,
) -> dict[str, dict[str, float]]:
    """
    Compute a global (peer-group) baseline from all activity records.
    Used as fallback for employees with insufficient personal history.
    """
    if not records:
        return {m: {"mean": 0.0, "std": 1.0, "median": 0.0, "mad": 1.0}
                for m in BASELINE_METRICS}

    if target_date is None:
        all_dates = [_as_date(r["date"]) for r in records]
        target_date = max(all_dates)

    window_start = target_date - timedelta(days=BASELINE_WINDOW_DAYS)
    window = [
        r for r in records
        if _as_date(r["date"]) < target_date
        and _as_date(r["date"]) >= window_start
    ]

    global_bl: dict[str, dict[str, float]] = {}
    for metric in BASELINE_METRICS:
        values = np.array([float(r.get(metric, 0) or 0) for r in window])
        global_bl[metric] = compute_baseline_stats(values)
    return global_bl


# ---------------------------------------------------------------------------
# DB-backed helpers
# ---------------------------------------------------------------------------


def records_to_baseline_db_objects(
    employee_id: str,
    baseline: dict[str, dict[str, float]],
) -> list[BaselineRecord]:
    """Convert a computed baseline dict into BaselineRecord objects for DB storage."""
    from datetime import datetime
    return [
        BaselineRecord(
            employee_id=employee_id,
            metric=metric,
            mean=stats["mean"],
            std=stats["std"],
            median=stats["median"],
            mad=stats["mad"],
            updated_at=datetime.utcnow(),
        )
        for metric, stats in baseline.items()
    ]


def robust_z(
    value: float,
    employee_id: str,
    metric: str,
    employee_baselines: dict[str, dict[str, dict[str, float]]],
    global_baseline: Optional[dict[str, dict[str, float]]] = None,
) -> tuple[float, bool]:
    """
    Compute robust z-score for a single observation.

    Returns (z_score, low_confidence).
    low_confidence is True when the personal baseline was not available
    and the global fallback was used.
    """
    emp_bl = employee_baselines.get(employee_id, {})
    if emp_bl and metric in emp_bl:
        stats = emp_bl[metric]
        return robust_z_score(value, stats), False

    # Fallback to global
    if global_baseline and metric in global_baseline:
        stats = global_baseline[metric]
        return robust_z_score(value, stats), True

    return 0.0, True


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _as_date(d) -> date:
    """Coerce a string, datetime or date to a date object."""
    if isinstance(d, date):
        return d
    s = str(d)[:10]
    return date.fromisoformat(s)
