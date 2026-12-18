"""
UEBA module configuration.

All weights and thresholds are illustrative starting points
chosen for demo clarity — they are NOT validated security thresholds
and should be tuned by a security team before any production use.
"""

from __future__ import annotations

import os

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
DATABASE_URL: str = os.getenv(
    "DATABASE_URL",
    "postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db",
)

# ---------------------------------------------------------------------------
# Risk-score component weights  (must sum to 100)
# ---------------------------------------------------------------------------
WEIGHT_FILE_ACCESS: int = 25        # unusual_file_access
WEIGHT_LOGIN_TIME: int = 20         # abnormal_login_time
WEIGHT_BULK_DOWNLOAD: int = 30      # bulk_download
WEIGHT_MULTI_MODULE: int = 25       # multi_module_correlation

assert WEIGHT_FILE_ACCESS + WEIGHT_LOGIN_TIME + WEIGHT_BULK_DOWNLOAD + WEIGHT_MULTI_MODULE == 100, \
    "Risk score weights must sum to 100"

# ---------------------------------------------------------------------------
# Risk level thresholds
# ---------------------------------------------------------------------------
LEVEL_LOW_MAX: int = 39
LEVEL_MEDIUM_MAX: int = 69
# 70-100 → high

# ---------------------------------------------------------------------------
# Anomaly detection
# ---------------------------------------------------------------------------
ISOLATION_FOREST_N_ESTIMATORS: int = 200
ISOLATION_FOREST_CONTAMINATION: float = float(
    os.getenv("UEBA_IF_CONTAMINATION", "0.08")
)
ISOLATION_FOREST_RANDOM_STATE: int = 42
MODEL_PATH: str = os.getenv(
    "UEBA_MODEL_PATH",
    "modules/ueba/artifacts/isolation_forest.joblib",
)

# ---------------------------------------------------------------------------
# Baseline
# ---------------------------------------------------------------------------
BASELINE_WINDOW_DAYS: int = 30      # rolling window (excludes today)
MIN_HISTORY_DAYS: int = 7           # minimum days before using personal baseline
MAD_EPSILON: float = 1e-6           # prevent division by zero in MAD z-score

# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------
CORRELATION_WINDOW_HOURS: int = int(os.getenv("UEBA_CORR_WINDOW_HOURS", "24"))
USE_MOCK_ALERTS: bool = os.getenv("UEBA_USE_MOCK_ALERTS", "false").lower() == "true"

# Points for correlated modules (1 / 2 / 3 distinct modules)
CORR_POINTS_ONE: int = 8
CORR_POINTS_TWO: int = 16
CORR_POINTS_THREE: int = 25

# ---------------------------------------------------------------------------
# Alert deduplication
# ---------------------------------------------------------------------------
DEDUP_WINDOW_HOURS: int = int(os.getenv("UEBA_DEDUP_WINDOW_HOURS", "24"))

# ---------------------------------------------------------------------------
# Synthetic data
# ---------------------------------------------------------------------------
SYNTHETIC_SEED: int = 42
NUM_EMPLOYEES: int = 120            # EMP101–EMP220
FIRST_EMP_ID: int = 101             # EMP101 is the first employee
HISTORY_DAYS: int = 60

# ---------------------------------------------------------------------------
# DLP integration
# ---------------------------------------------------------------------------

# Maximum points DLP can contribute to the multi-module correlation component
# (capped at WEIGHT_MULTI_MODULE = 25).
DLP_CONTRIBUTION_MAX: int = 25

# Double-count cap: when both DLP bulk_download and UEBA bulk_download fire,
# their combined contribution to the final score is capped at this value.
# UEBA bulk_download max is WEIGHT_BULK_DOWNLOAD (30); DLP gets credit only
# for the difference up to this joint cap.
DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP: int = 35

# HTTP fallback settings (used when DB row count for DLP is 0)
DLP_HTTP_URL: str = os.getenv("DLP_HTTP_URL", "http://localhost:8000")
DLP_HTTP_TIMEOUT: float = float(os.getenv("DLP_HTTP_TIMEOUT", "3.0"))
DLP_HTTP_RETRIES: int = int(os.getenv("DLP_HTTP_RETRIES", "2"))

# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------
FRONTEND_ORIGIN: str = os.getenv("FRONTEND_ORIGIN", "http://localhost:3000")
