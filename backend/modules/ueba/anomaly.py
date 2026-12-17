"""
Anomaly detection using Isolation Forest.

Features used:
  - Raw metrics: files_accessed, confidential_files_accessed, downloads,
                 failed_logins, login_hour, device_count, off_hours_flag
  - Robust z-scores vs the employee's own 30-day baseline for each metric
  - off_hours_flag (binary)

The model is trained on the full activity dataset (all employees, all days).
Per-employee deviation is enforced through the z-score features, so the
model learns that an event is anomalous *relative to that person's normal*,
not just globally extreme.

Model is saved/loaded via joblib.  Anomaly scores are normalised to [0, 1]
where 1 is most anomalous.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

from modules.ueba.config import (
    ISOLATION_FOREST_CONTAMINATION,
    ISOLATION_FOREST_N_ESTIMATORS,
    ISOLATION_FOREST_RANDOM_STATE,
    MODEL_PATH,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Feature engineering
# ---------------------------------------------------------------------------

RAW_FEATURES = [
    "files_accessed",
    "confidential_files_accessed",
    "downloads",
    "failed_logins",
    "login_hour",
    "device_count",
    "off_hours_flag",
]

Z_FEATURES = [
    "files_accessed",
    "confidential_files_accessed",
    "downloads",
    "failed_logins",
    "login_hour",
]


def build_feature_vector(
    record: dict,
    employee_baselines: dict[str, dict[str, dict[str, float]]],
    global_baseline: Optional[dict[str, dict[str, float]]] = None,
) -> np.ndarray:
    """
    Build a feature vector for one activity record.

    Returns a 1-D numpy array: [raw features..., z-score features..., off_hours].
    """
    from modules.ueba.baseline import robust_z

    raw = np.array([float(record.get(f, 0) or 0) for f in RAW_FEATURES], dtype=float)

    z_scores = np.array(
        [
            robust_z(
                float(record.get(m, 0) or 0),
                record["employee_id"],
                m,
                employee_baselines,
                global_baseline,
            )[0]
            for m in Z_FEATURES
        ],
        dtype=float,
    )

    return np.concatenate([raw, z_scores])


def build_feature_matrix(
    records: list[dict],
    employee_baselines: dict[str, dict[str, dict[str, float]]],
    global_baseline: Optional[dict[str, dict[str, float]]] = None,
) -> np.ndarray:
    """Build a feature matrix (n_samples × n_features) from a list of records."""
    return np.vstack(
        [build_feature_vector(r, employee_baselines, global_baseline) for r in records]
    )


# ---------------------------------------------------------------------------
# Model training and persistence
# ---------------------------------------------------------------------------


def train_model(
    feature_matrix: np.ndarray,
) -> "IsolationForest":  # noqa: F821
    """Train an Isolation Forest model and return it."""
    from sklearn.ensemble import IsolationForest

    model = IsolationForest(
        n_estimators=ISOLATION_FOREST_N_ESTIMATORS,
        contamination=ISOLATION_FOREST_CONTAMINATION,
        random_state=ISOLATION_FOREST_RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(feature_matrix)
    logger.info(
        "Isolation Forest trained on %d samples, %d features",
        feature_matrix.shape[0],
        feature_matrix.shape[1],
    )
    return model


def save_model(model, path: Optional[str] = None) -> None:
    """Persist the trained model to disk."""
    model_path = Path(path or MODEL_PATH)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    logger.info("Model saved to %s", model_path)


def load_model(path: Optional[str] = None):
    """Load the model from disk.  Returns None if not found."""
    model_path = Path(path or MODEL_PATH)
    if not model_path.exists():
        logger.warning("Model not found at %s — will retrain", model_path)
        return None
    model = joblib.load(model_path)
    logger.info("Model loaded from %s", model_path)
    return model


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def score_to_anomaly_probability(raw_score: float) -> float:
    """
    Convert sklearn IsolationForest decision_function output to [0, 1].

    decision_function returns negative scores for anomalies (more negative = more
    anomalous) and positive scores for normal data.

    We normalise so that:
    - 0.0 = perfectly normal
    - 1.0 = maximally anomalous
    """
    # Clip to a practical range before sigmoid-like transformation
    # Raw IF scores are typically in [-0.5, 0.5]
    clipped = np.clip(raw_score, -1.0, 1.0)
    # Map [-1, 1] → [1, 0]  (invert: more negative → higher anomaly probability)
    normalised = (1.0 - clipped) / 2.0
    return float(np.clip(normalised, 0.0, 1.0))


def predict_anomaly_scores(
    model,
    feature_matrix: np.ndarray,
) -> np.ndarray:
    """
    Return per-record anomaly scores in [0, 1].  1 = most anomalous.
    """
    raw_scores = model.decision_function(feature_matrix)
    return np.array([score_to_anomaly_probability(s) for s in raw_scores])


def predict_single(
    model,
    record: dict,
    employee_baselines: dict[str, dict[str, dict[str, float]]],
    global_baseline: Optional[dict[str, dict[str, float]]] = None,
) -> float:
    """Return the anomaly score [0, 1] for a single record."""
    vec = build_feature_vector(record, employee_baselines, global_baseline)
    return predict_anomaly_scores(model, vec.reshape(1, -1))[0]


# ---------------------------------------------------------------------------
# Per-metric z-score flags (for explainability)
# ---------------------------------------------------------------------------


def compute_metric_flags(
    record: dict,
    employee_baselines: dict[str, dict[str, dict[str, float]]],
    global_baseline: Optional[dict[str, dict[str, float]]] = None,
    threshold_z: float = 3.0,
) -> dict[str, dict]:
    """
    For each metric, return whether it is flagged and its z-score.

    Returns
    -------
    dict metric → {z_score, flagged, low_confidence, observed, baseline_median}
    """
    from modules.ueba.baseline import robust_z

    result = {}
    for metric in Z_FEATURES:
        observed = float(record.get(metric, 0) or 0)
        z, low_conf = robust_z(observed, record["employee_id"], metric,
                                employee_baselines, global_baseline)
        emp_bl = employee_baselines.get(record["employee_id"], {})
        bl_stats = emp_bl.get(metric) or (global_baseline or {}).get(metric) or {}
        result[metric] = {
            "z_score": round(z, 2),
            "flagged": abs(z) > threshold_z,
            "low_confidence": low_conf,
            "observed": observed,
            "baseline_median": round(bl_stats.get("median", 0), 2),
            "baseline_mad": round(bl_stats.get("mad", 0), 2),
        }
    return result
