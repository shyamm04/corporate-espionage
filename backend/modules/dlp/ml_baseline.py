"""
ML Baseline v2 - per-employee Mahalanobis distance, calibrated with an F-test.

WHAT IT DOES
  Learns each employee's normal daily behaviour from the last 30 days and
  scores how unusual the current day is.  Score is derived from a p-value:

      score = 20 * -log10(p_value)        (clipped to 0..100)

      score  0  -> p = 1      (completely ordinary day)
      score 20  -> p = 0.1    (1 in 10 normal days looks like this)
      score 40  -> p = 0.01
      score 60  -> p = 0.001  (1 in 1000 normal days)  <-- suggested threshold
      score 100 -> p <= 1e-5  (clipped; use raw mahalanobis_sq / z-scores
                               from get_anomaly_details() to see how far past)

FEATURES (7, one value per employee per local calendar day)
  total_downloads, total_accesses            file volume
  failed_logins                              brute-force / credential stuffing
  unique_cities                              unusual / multiple locations
  login_count                                session pattern (successful logins)
  off_hours_logins                           successful logins outside work hours
  off_hours_file_events                      file events outside work hours

WHY THIS DESIGN
  * Mahalanobis distance extrapolates (500 files > 200 files), unlike
    IsolationForest, and is explainable (per-feature z-scores).
  * One-sided per feature: only deviations ABOVE the employee's mean count.
    Low volume is not a security concern, and one low feature no longer
    cancels a high one (e.g. 2 downloads + 10 failed logins still scores high).
  * Calibration uses Hotelling's T^2 / F distribution for a NEW observation
    with estimated mean+covariance, which is the correct small-sample
    version of the chi-square shortcut (chi-square overstates rarity at n=30).
  * Covariance is shrunk toward identity (Ledoit-Wolf coefficient, floor 0.05)
    because 30 days is a noisy basis for a 7x7 covariance.
  * Days are bucketed by LOCAL date (IST), and work hours are evaluated in
    local time.  login_hour as a raw feature is gone; "off hours" counts
    replace it, so there is no -1 'no login' sentinel and no UTC/local mix-up.

KNOWN LIMITATIONS (be upfront about these in the presentation)
  * Features that never varied in training (e.g. unique_cities when every
    day is Bengaluru) cannot be learned.  They are scored against a fixed
    prior scale (MIN_STD) - a heuristic, not a statistic.  The p-value is
    therefore approximate whenever such features deviate.
  * Gaussian assumption: counts are skewed and bounded, so real data may
    be heavier-tailed than the F distribution assumes.  Run evaluate_model()
    to measure the actual false-positive rate instead of trusting the theory.
  * Clipping negative deviations makes the test somewhat conservative.
  * Training data in this project is synthetic; results show the method
    works, not how it performs on real employees.
  * Score saturates at 100 (p<=1e-5) by design; raw distance does not.

TRAINING: once, from seed_data.py (no retraining per event).
SCORING:  detector.py loads the saved model (cached in memory).
"""

import os
import pickle
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

import numpy as np
from scipy.stats import f as f_dist
from sklearn.covariance import LedoitWolf

# ----------------------------------------------------------------- config
MODEL_VERSION = 2
MODELS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "models_store")
)

LOCAL_TZ = timezone(timedelta(hours=5, minutes=30))   # IST, no DST
WORK_START_HOUR = 7      # local; off-hours = hour < 7 or hour >= 20
WORK_END_HOUR = 20       # TODO: read per-employee hours from the baseline table

TRAIN_DAYS = 30
MIN_ACTIVE_DAYS = 10
MIN_STD = 0.5            # scale floor for count features (prior for constants)
MIN_SHRINKAGE = 0.05
SCORE_PER_DECADE = 20.0  # score points per factor-of-10 in p-value

FEATURE_NAMES = [
    "total_downloads",        # file volume
    "total_accesses",         # file volume
    "failed_logins",          # brute-force / credential stuffing
    "unique_cities",          # unusual / multiple locations
    "login_count",            # session count (successful logins)
    "avg_session_duration",   # minutes; short sessions = recon, very long = data staging
    "off_hours_file_events",  # file events outside work hours
]

_MODEL_CACHE = {}


# ------------------------------------------------------------ time helpers
def _to_local(ts: datetime) -> datetime:
    """Naive timestamps are assumed to be UTC (VERIFY against your seed data)."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(LOCAL_TZ)


def _is_off_hours(local_dt: datetime) -> bool:
    return not (WORK_START_HOUR <= local_dt.hour < WORK_END_HOUR)


def _get_model_path(employee_id: str) -> str:
    return os.path.join(MODELS_DIR, f"{employee_id}_model.pkl")


# ------------------------------------------------------- feature building
def _day_vector(file_rows, login_rows) -> list:
    """One day's 7 features from that day's file events and login events."""
    downloads = accesses = off_files = 0
    for r in file_rows:
        if r.action == "download":
            downloads += r.file_count
        elif r.action == "access":
            accesses += r.file_count
        if _is_off_hours(_to_local(r.timestamp)):
            off_files += 1

    successes = [l for l in login_rows if l.success]
    failed    = len(login_rows) - len(successes)
    cities    = len({l.city for l in login_rows if l.city})

    # avg session duration from logout_time if available, else 0 (unknown)
    durations = [
        l.session_duration_minutes for l in successes
        if getattr(l, "session_duration_minutes", None) is not None
    ]
    avg_session = float(sum(durations) / len(durations)) if durations else 0.0

    return [downloads, accesses, failed, cities,
            len(successes), avg_session, off_files]


def _fetch_rows(employee_id: str, db, since_utc: datetime):
    """One query per table (instead of 60). Grouping by local date is done in
    Python, so the since_utc cutoff is just a generous window."""
    from models import FileEvent, LoginEvent
    file_rows = db.query(FileEvent).filter(
        FileEvent.employee_id == employee_id,
        FileEvent.timestamp >= since_utc).all()
    login_rows = db.query(LoginEvent).filter(
        LoginEvent.employee_id == employee_id,
        LoginEvent.timestamp >= since_utc).all()
    return file_rows, login_rows


def _group_by_local_date(rows):
    grouped = defaultdict(list)
    for r in rows:
        grouped[_to_local(r.timestamp).date()].append(r)
    return grouped


def _extract_daily_features(employee_id: str, db, reference_date=None) -> np.ndarray:
    """(TRAIN_DAYS, 7) array: the TRAIN_DAYS local days before today."""
    now = reference_date or datetime.now(timezone.utc)
    today_local = _to_local(now).date()
    file_rows, login_rows = _fetch_rows(
        employee_id, db, now - timedelta(days=TRAIN_DAYS + 2))
    f_by, l_by = _group_by_local_date(file_rows), _group_by_local_date(login_rows)

    rows = []
    for k in range(1, TRAIN_DAYS + 1):
        d = today_local - timedelta(days=k)
        rows.append(_day_vector(f_by.get(d, []), l_by.get(d, [])))
    return np.array(rows, dtype=float)


# ------------------------------------------------------------ fit / score
def _fit(X: np.ndarray):
    """Fit mean, scale and shrunk precision matrix. Returns dict or None."""
    n, p = X.shape
    if n - p < 2:
        return None

    mean = X.mean(axis=0)
    raw_std = X.std(axis=0, ddof=1)
    std = np.maximum(raw_std, MIN_STD)
    learned = np.where(raw_std > 1e-6)[0]          # features with real variance

    R = np.eye(p)                                   # constants: independent, unit scale
    shrinkage = 1.0
    if len(learned) >= 2:
        Z = (X[:, learned] - mean[learned]) / std[learned]
        shrinkage = float(np.clip(
            LedoitWolf(assume_centered=True).fit(Z).shrinkage_,
            MIN_SHRINKAGE, 1.0))
        corr = np.nan_to_num(np.corrcoef(Z, rowvar=False))
        R[np.ix_(learned, learned)] = (
            (1 - shrinkage) * corr + shrinkage * np.eye(len(learned)))

    try:
        precision = np.linalg.inv(R)
    except np.linalg.LinAlgError:
        return None

    return {
        "mean": mean, "std": std, "precision": precision,
        "n": n, "p": p, "shrinkage": shrinkage,
        "learned_features": [FEATURE_NAMES[i] for i in learned],
    }


def _score(params: dict, x: np.ndarray):
    """Returns (score, p_value, mahalanobis_sq, signed_z)."""
    z = (x - params["mean"]) / params["std"]
    z_up = np.maximum(z, 0.0)                       # one-sided, per feature
    d2 = float(z_up @ params["precision"] @ z_up)

    n, p = params["n"], params["p"]
    # Prediction-region statistic for a NEW observation (Hotelling T^2 -> F)
    f_stat = d2 * (n / (n + 1.0)) * (n - p) / (p * (n - 1.0))
    p_value = float(f_dist.sf(f_stat, p, n - p))

    score = SCORE_PER_DECADE * -np.log10(max(p_value, 1e-300))
    return float(min(100.0, max(0.0, score))), p_value, d2, z


# ------------------------------------------------------------------ public
def train_model(employee_id: str, db) -> bool:
    X = _extract_daily_features(employee_id, db)
    if np.sum(X[:, 0] > 0) < MIN_ACTIVE_DAYS:
        return False
    params = _fit(X)
    if params is None:
        return False

    params.update({
        "version": MODEL_VERSION,
        "feature_names": FEATURE_NAMES,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    })
    os.makedirs(MODELS_DIR, exist_ok=True)
    with open(_get_model_path(employee_id), "wb") as f:
        pickle.dump(params, f)
    _MODEL_CACHE.pop(_get_model_path(employee_id), None)
    return True


def _load(employee_id: str):
    path = _get_model_path(employee_id)
    if not os.path.exists(path):
        return None
    mtime = os.path.getmtime(path)
    cached = _MODEL_CACHE.get(path)
    if cached and cached[0] == mtime:
        return cached[1]
    with open(path, "rb") as f:
        data = pickle.load(f)
    if data.get("version") != MODEL_VERSION:       # old IsolationForest/v1 file
        return None
    _MODEL_CACHE[path] = (mtime, data)
    return data


def get_anomaly_details(employee_id: str, today_features: list):
    """Full explanation, or None if there is no usable model."""
    params = _load(employee_id)
    if params is None:
        return None
    x = np.array(today_features, dtype=float)
    if x.shape != (len(FEATURE_NAMES),):
        raise ValueError(f"expected {len(FEATURE_NAMES)} features, got {x.shape}")

    score, p_value, d2, z = _score(params, x)
    z_up = np.maximum(z, 0.0)
    share = z_up * (params["precision"] @ z_up)     # sums to d2
    order = np.argsort(-share)
    return {
        "score": round(score, 1),
        "p_value": p_value,
        "mahalanobis_sq": round(d2, 2),
        "zscores": {n: round(float(v), 2) for n, v in zip(FEATURE_NAMES, z)},
        "contributions": {n: round(float(v), 2) for n, v in zip(FEATURE_NAMES, share)},
        "top_drivers": [FEATURE_NAMES[i] for i in order[:3] if share[i] > 0],
    }


def get_anomaly_score(employee_id: str, today_features: list) -> float:
    """0-100 score; -1.0 if no (current-version) model exists."""
    details = get_anomaly_details(employee_id, today_features)
    return -1.0 if details is None else details["score"]


def get_feature_explanation(employee_id: str, today_features: list) -> dict:
    details = get_anomaly_details(employee_id, today_features)
    return {} if details is None else details["zscores"]


def get_today_features(employee_id: str, current_file_count: int,
                       current_action: str, current_domain: str, db,
                       include_current: bool = True) -> list:
    """
    Today's (local date) feature vector, in FEATURE_NAMES order.

    include_current=True appends the event being analysed.  Set it to False if
    detector.py has ALREADY committed that event to file_events before scoring,
    otherwise it is counted twice.  current_domain is unused here (domain checks
    are handled by the rules, not the ML).
    """
    now = datetime.now(timezone.utc)
    today_local = _to_local(now).date()
    file_rows, login_rows = _fetch_rows(employee_id, db, now - timedelta(days=2))

    file_rows = [r for r in file_rows if _to_local(r.timestamp).date() == today_local]
    login_rows = [l for l in login_rows if _to_local(l.timestamp).date() == today_local]

    if include_current:
        file_rows.append(SimpleNamespace(
            action=current_action, file_count=current_file_count, timestamp=now))
    return _day_vector(file_rows, login_rows)


def evaluate_model(employee_id: str, db, threshold: float = 60.0) -> dict:
    """
    Empirical false-positive check on the training days:
      in_sample  - score each training day with the model fitted on all days
      leave_one_out - refit without day i, then score day i (honest estimate)
    """
    X = _extract_daily_features(employee_id, db)
    full = _fit(X)
    if full is None:
        return {}
    in_sample = [_score(full, x)[0] for x in X]
    loo = []
    for i in range(len(X)):
        p = _fit(np.delete(X, i, axis=0))
        loo.append(_score(p, X[i])[0])
    return {
        "n_days": len(X),
        "in_sample_fp_rate": float(np.mean(np.array(in_sample) >= threshold)),
        "loo_fp_rate": float(np.mean(np.array(loo) >= threshold)),
        "loo_max_score": round(max(loo), 1),
        "loo_mean_score": round(float(np.mean(loo)), 1),
        "shrinkage": round(full["shrinkage"], 3),
        "learned_features": full["learned_features"],
    }
