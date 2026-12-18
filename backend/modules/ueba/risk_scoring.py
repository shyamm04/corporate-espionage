"""
Explainable risk scoring (0–100) for UEBA.

Each component scales smoothly with deviation severity (not binary).
Weights are illustrative starting points — NOT validated security thresholds.
See config.py and README_UEBA.md.

Levels:
  0–39   → low    → "No action"
  40–69  → medium → "Monitor and review activity"
  70–100 → high   → "Escalate for human investigation"
"""

from __future__ import annotations

import logging
import math
from typing import Optional

from modules.ueba.config import (
    LEVEL_LOW_MAX,
    LEVEL_MEDIUM_MAX,
    WEIGHT_BULK_DOWNLOAD,
    WEIGHT_FILE_ACCESS,
    WEIGHT_LOGIN_TIME,
    WEIGHT_MULTI_MODULE,
)
from modules.ueba.schemas import EmployeeRisk, RiskComponent

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Level classification
# ---------------------------------------------------------------------------


def score_to_level(score: int) -> str:
    if score <= LEVEL_LOW_MAX:
        return "low"
    if score <= LEVEL_MEDIUM_MAX:
        return "medium"
    return "high"


def level_to_recommendation(level: str) -> str:
    return {
        "low": "No action required. Continue routine monitoring.",
        "medium": "Monitor and review activity. Flag for supervisor awareness.",
        "high": "Escalate for human investigation. Do not take automated disciplinary action.",
    }.get(level, "Review activity.")


# ---------------------------------------------------------------------------
# Smooth scaling helpers
# ---------------------------------------------------------------------------


def _sigmoid_scale(z: float, midpoint: float = 3.0, steepness: float = 0.6) -> float:
    """
    Map a z-score to [0, 1] using a sigmoid.
    At z = midpoint the value is ~0.5; at z = 0 it is near 0.
    Exponent is clamped to [-500, 500] to prevent math range error on extreme z-scores.
    """
    exp_arg = -steepness * (z - midpoint)
    exp_arg = max(-500.0, min(500.0, exp_arg))  # clamp before exp
    return 1.0 / (1.0 + math.exp(exp_arg))


def _linear_scale(value: float, threshold: float, cap: float) -> float:
    """Linear scale from 0 at threshold → 1 at cap, clamped."""
    if value <= threshold:
        return 0.0
    return min(1.0, (value - threshold) / max(cap - threshold, 1e-6))


# ---------------------------------------------------------------------------
# Individual component scorers
# ---------------------------------------------------------------------------


def score_file_access(metric_flags: dict) -> tuple[float, str]:
    """
    Score the unusual_file_access component.
    Uses z-scores for files_accessed and confidential_files_accessed.
    """
    fa_z = metric_flags.get("files_accessed", {}).get("z_score", 0.0)
    ca_z = metric_flags.get("confidential_files_accessed", {}).get("z_score", 0.0)
    ca_obs = metric_flags.get("confidential_files_accessed", {}).get("observed", 0)
    fa_obs = metric_flags.get("files_accessed", {}).get("observed", 0)
    fa_med = metric_flags.get("files_accessed", {}).get("baseline_median", 0)
    ca_med = metric_flags.get("confidential_files_accessed", {}).get("baseline_median", 0)

    # Weight confidential files more heavily
    combined_z = max(fa_z, ca_z * 1.5)
    scale = _sigmoid_scale(combined_z, midpoint=3.0, steepness=0.7)
    points = scale * WEIGHT_FILE_ACCESS

    if fa_z > 2 or ca_z > 2:
        evidence = (
            f"Files accessed: {int(fa_obs)} (baseline median: {fa_med:.0f}, z={fa_z:.1f}). "
            f"Confidential files: {int(ca_obs)} (baseline median: {ca_med:.0f}, z={ca_z:.1f})."
        )
    else:
        evidence = f"Files accessed: {int(fa_obs)} (within normal range, z={fa_z:.1f})."

    return round(points, 2), evidence


def score_login_time(metric_flags: dict, record: dict) -> tuple[float, str]:
    """
    Score the abnormal_login_time component.
    Combines login-hour z-score with off_hours_flag.
    """
    lh_z = metric_flags.get("login_hour", {}).get("z_score", 0.0)
    login_hour = record.get("login_hour", 9.0) or 9.0
    off_hours = bool(record.get("off_hours_flag", False))
    lh_med = metric_flags.get("login_hour", {}).get("baseline_median", 9.0)

    scale = _sigmoid_scale(abs(lh_z), midpoint=2.5, steepness=0.8)
    if off_hours:
        scale = max(scale, 0.6)   # floor: off-hours always contributes something
    points = scale * WEIGHT_LOGIN_TIME

    h = int(login_hour)
    m = int((login_hour - h) * 60)
    evidence = (
        f"Login at {h:02d}:{m:02d} (baseline median: {lh_med:.1f}h, z={lh_z:.1f}). "
        f"{'OFF-HOURS flag set.' if off_hours else 'Within business hours.'}"
    )
    return round(points, 2), evidence


def score_bulk_download(metric_flags: dict) -> tuple[float, str]:
    """
    Score the bulk_download component.
    Uses z-score for downloads.
    """
    dl_z = metric_flags.get("downloads", {}).get("z_score", 0.0)
    dl_obs = metric_flags.get("downloads", {}).get("observed", 0)
    dl_med = metric_flags.get("downloads", {}).get("baseline_median", 0)

    scale = _sigmoid_scale(dl_z, midpoint=3.0, steepness=0.7)
    points = scale * WEIGHT_BULK_DOWNLOAD

    evidence = (
        f"Downloads: {int(dl_obs)} (baseline median: {dl_med:.0f}, z={dl_z:.1f})."
    )
    return round(points, 2), evidence


def score_multi_module(correlation_points: float, narrative: str) -> tuple[float, str]:
    """
    Score the multi_module_correlation component.
    correlation_points is already pre-computed by correlation.py.
    """
    points = min(float(correlation_points), float(WEIGHT_MULTI_MODULE))
    evidence = narrative if narrative else "No correlated alerts from other modules."
    return round(points, 2), evidence


# ---------------------------------------------------------------------------
# Main scoring function
# ---------------------------------------------------------------------------


def compute_risk_score(
    employee_id: str,
    record: dict,
    metric_flags: dict,
    correlation_points: float = 0.0,
    correlation_narrative: str = "",
    low_confidence: bool = False,
) -> EmployeeRisk:
    """
    Compute the full explainable risk score for one employee's day.

    Parameters
    ----------
    employee_id:
        The employee being scored.
    record:
        Today's activity dict.
    metric_flags:
        Output of anomaly.compute_metric_flags().
    correlation_points:
        Pre-computed multi-module correlation points (0–25).
    correlation_narrative:
        Human-readable explanation from correlation.py.
    low_confidence:
        True when personal baseline was insufficient.

    Returns
    -------
    EmployeeRisk with all components and recommendation.
    """
    fa_points, fa_evidence = score_file_access(metric_flags)
    lt_points, lt_evidence = score_login_time(metric_flags, record)
    bd_points, bd_evidence = score_bulk_download(metric_flags)
    mm_points, mm_evidence = score_multi_module(correlation_points, correlation_narrative)

    total = fa_points + lt_points + bd_points + mm_points
    score = max(0, min(100, int(round(total))))
    level = score_to_level(score)
    recommendation = level_to_recommendation(level)

    components = [
        RiskComponent(
            name="Unusual file access",
            max_points=WEIGHT_FILE_ACCESS,
            points=fa_points,
            detected=fa_points > WEIGHT_FILE_ACCESS * 0.3,
            evidence=fa_evidence,
        ),
        RiskComponent(
            name="Abnormal login time",
            max_points=WEIGHT_LOGIN_TIME,
            points=lt_points,
            detected=lt_points > WEIGHT_LOGIN_TIME * 0.3,
            evidence=lt_evidence,
        ),
        RiskComponent(
            name="Bulk downloads",
            max_points=WEIGHT_BULK_DOWNLOAD,
            points=bd_points,
            detected=bd_points > WEIGHT_BULK_DOWNLOAD * 0.3,
            evidence=bd_evidence,
        ),
        RiskComponent(
            name="Multi-module correlated alerts",
            max_points=WEIGHT_MULTI_MODULE,
            points=mm_points,
            detected=mm_points > 0,
            evidence=mm_evidence,
        ),
    ]

    logger.debug(
        "Risk score for %s: %d (%s)  [FA=%.1f, LT=%.1f, BD=%.1f, MM=%.1f]",
        employee_id, score, level, fa_points, lt_points, bd_points, mm_points,
    )

    return EmployeeRisk(
        employee_id=employee_id,
        score=score,
        level=level,
        components=components,
        recommendation=recommendation,
        low_confidence=low_confidence,
    )
