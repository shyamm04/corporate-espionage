"""
Synthetic employee activity data generator.

All data is SYNTHETIC — no real employees are modelled.
Seeded for reproducibility (seed = config.SYNTHETIC_SEED).

Employees EMP101–EMP220 (120 employees), 60 days of history.
Each employee has a randomised personal baseline drawn at startup
so the anomaly detection must learn individual behaviour, not just
apply fixed global thresholds.

EMP104 is the hero demo case:
  - Days 1–59: entirely normal (personal baseline behaviour)
  - Day 60 (final): login ~02:30, ~300 confidential files, ~150 downloads,
    several failed logins → should score HIGH RISK.
"""

from __future__ import annotations

import logging
import random
from datetime import date, timedelta
from typing import Optional

import numpy as np

from modules.ueba.config import (
    HISTORY_DAYS,
    NUM_EMPLOYEES,
    SYNTHETIC_SEED,
)
from modules.ueba.schemas import ActivityRecord

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

FIRST_EMP_ID = 101
HERO_EMP = "EMP104"

# Fraction of days that get noisy-but-benign spikes
NOISE_FRACTION = 0.08

# Employees that have naturally elevated suspicious patterns (but not demo-level)
_SUSPICIOUS_PROPORTION = 0.05  # ~6 employees


# ---------------------------------------------------------------------------
# Per-employee profile
# ---------------------------------------------------------------------------


def _make_employee_profiles(rng: random.Random, np_rng: np.random.Generator) -> dict:
    """
    Build a stable per-employee behavioural profile.
    Returns a dict keyed by employee_id.
    """
    profiles: dict[str, dict] = {}
    employee_ids = [f"EMP{FIRST_EMP_ID + i}" for i in range(NUM_EMPLOYEES)]
    n_suspicious = max(1, int(NUM_EMPLOYEES * _SUSPICIOUS_PROPORTION))
    suspicious_ids = set(rng.sample(employee_ids, n_suspicious))
    # Ensure the hero never appears in the random suspicious set
    suspicious_ids.discard(HERO_EMP)

    for eid in employee_ids:
        if eid in suspicious_ids:
            # Naturally elevated — heavier user, some after-hours
            profiles[eid] = {
                "mean_login": float(np_rng.uniform(7.0, 20.0)),
                "std_login": float(np_rng.uniform(1.5, 3.5)),
                "mean_files": float(np_rng.uniform(15, 40)),
                "std_files": float(np_rng.uniform(5, 12)),
                "conf_ratio": float(np_rng.uniform(0.1, 0.25)),
                "mean_downloads": float(np_rng.uniform(5, 20)),
                "std_downloads": float(np_rng.uniform(2, 8)),
                "fail_rate": float(np_rng.uniform(0.1, 0.4)),
                "mean_devices": float(np_rng.uniform(1.0, 2.5)),
                "off_hours_rate": float(np_rng.uniform(0.05, 0.20)),
            }
        else:
            # Normal employee
            profiles[eid] = {
                "mean_login": float(np_rng.uniform(8.0, 10.5)),
                "std_login": float(np_rng.uniform(0.3, 1.2)),
                "mean_files": float(np_rng.uniform(5, 10)),
                "std_files": float(np_rng.uniform(1, 4)),
                "conf_ratio": float(np_rng.uniform(0.0, 0.08)),
                "mean_downloads": float(np_rng.uniform(2, 5)),
                "std_downloads": float(np_rng.uniform(0.5, 2)),
                "fail_rate": float(np_rng.uniform(0.0, 0.1)),
                "mean_devices": 1.0,
                "off_hours_rate": float(np_rng.uniform(0.0, 0.03)),
            }

    # Hero employee — normal profile (the anomaly is on day 60 only)
    profiles[HERO_EMP] = {
        "mean_login": 9.0,
        "std_login": 0.5,
        "mean_files": 7.0,
        "std_files": 2.0,
        "conf_ratio": 0.03,
        "mean_downloads": 3.0,
        "std_downloads": 1.0,
        "fail_rate": 0.02,
        "mean_devices": 1.0,
        "off_hours_rate": 0.01,
    }
    return profiles


# ---------------------------------------------------------------------------
# Single-day generator
# ---------------------------------------------------------------------------


def _generate_day(
    employee_id: str,
    day_date: date,
    profile: dict,
    np_rng: np.random.Generator,
    rng: random.Random,
    is_anomaly: bool = False,
    noisy: bool = False,
) -> ActivityRecord:
    """Generate one ActivityRecord for one employee on one day."""

    if is_anomaly:
        # Hero demo anomaly: EMP104 day 60
        login_hour = float(np_rng.normal(2.5, 0.3))          # ~02:30
        files_accessed = int(np_rng.normal(300, 20))
        conf_files = int(np_rng.normal(280, 15))
        downloads = int(np_rng.normal(150, 10))
        failed_logins = int(np_rng.poisson(5))
        device_count = rng.choice([2, 3])
        off_hours = True
    elif noisy:
        # Noisy-but-benign day: modest spike, still plausibly normal
        login_hour = float(np_rng.normal(profile["mean_login"] + 1.5, profile["std_login"]))
        files_accessed = int(np_rng.normal(profile["mean_files"] * 2.5, profile["std_files"] * 2))
        conf_files = max(0, int(files_accessed * profile["conf_ratio"] * 1.5))
        downloads = int(np_rng.normal(profile["mean_downloads"] * 2, profile["std_downloads"] * 2))
        failed_logins = int(np_rng.poisson(profile["fail_rate"] + 0.5))
        device_count = max(1, int(np_rng.normal(profile["mean_devices"], 0.5)))
        off_hours = login_hour < 7 or login_hour > 20
    else:
        # Normal day
        login_hour = float(np_rng.normal(profile["mean_login"], profile["std_login"]))
        files_accessed = max(0, int(np_rng.normal(profile["mean_files"], profile["std_files"])))
        conf_files = max(0, int(files_accessed * profile["conf_ratio"]))
        downloads = max(0, int(np_rng.normal(profile["mean_downloads"], profile["std_downloads"])))
        failed_logins = int(np_rng.poisson(profile["fail_rate"]))
        device_count = max(1, int(np_rng.normal(profile["mean_devices"], 0.3)))
        # Occasional off-hours
        off_hours = (rng.random() < profile["off_hours_rate"]) or (login_hour < 7 or login_hour > 20)

    # Clamp to sensible ranges
    login_hour = max(0.0, min(23.99, login_hour))
    files_accessed = max(0, files_accessed)
    conf_files = min(conf_files, files_accessed)
    downloads = max(0, downloads)
    failed_logins = max(0, failed_logins)
    device_count = max(1, device_count)

    return ActivityRecord(
        employee_id=employee_id,
        date=str(day_date),
        login_hour=round(login_hour, 2),
        files_accessed=files_accessed,
        confidential_files_accessed=conf_files,
        downloads=downloads,
        failed_logins=failed_logins,
        device_count=device_count,
        off_hours_flag=off_hours,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_all_activity(
    end_date: Optional[date] = None,
    include_hero_anomaly: bool = True,
) -> list[ActivityRecord]:
    """
    Generate HISTORY_DAYS of activity for all NUM_EMPLOYEES employees.

    Parameters
    ----------
    end_date:
        The last date in the generated history.  Defaults to today.
    include_hero_anomaly:
        When True, the final day for EMP104 is an anomalous day.

    Returns
    -------
    list[ActivityRecord]
        All records sorted by employee_id then date.
    """
    rng = random.Random(SYNTHETIC_SEED)
    np_rng = np.random.default_rng(SYNTHETIC_SEED)

    if end_date is None:
        end_date = date.today()

    profiles = _make_employee_profiles(rng, np_rng)
    all_records: list[ActivityRecord] = []

    employee_ids = sorted(profiles.keys())

    for eid in employee_ids:
        profile = profiles[eid]
        for day_offset in range(HISTORY_DAYS):
            day_date = end_date - timedelta(days=HISTORY_DAYS - 1 - day_offset)
            is_last_day = day_offset == HISTORY_DAYS - 1
            is_anomaly = is_last_day and eid == HERO_EMP and include_hero_anomaly
            is_noisy = (not is_anomaly) and (rng.random() < NOISE_FRACTION)
            record = _generate_day(eid, day_date, profile, np_rng, rng,
                                   is_anomaly=is_anomaly, noisy=is_noisy)
            all_records.append(record)

    logger.info(
        "Generated %d activity records (%d employees × %d days)",
        len(all_records), NUM_EMPLOYEES, HISTORY_DAYS,
    )
    return all_records


def generate_hero_anomaly(end_date: Optional[date] = None) -> ActivityRecord:
    """
    Generate only the EMP104 anomaly day (for the simulate endpoint).
    Uses the same seed so it is deterministic.
    """
    rng = random.Random(SYNTHETIC_SEED + 999)
    np_rng = np.random.default_rng(SYNTHETIC_SEED + 999)
    if end_date is None:
        end_date = date.today()
    profiles = _make_employee_profiles(rng, np_rng)
    return _generate_day(
        HERO_EMP, end_date, profiles[HERO_EMP], np_rng, rng, is_anomaly=True
    )


def generate_normal_day(employee_id: str, day_date: Optional[date] = None) -> ActivityRecord:
    """Generate a single normal day for any employee (used in tests)."""
    rng = random.Random(SYNTHETIC_SEED)
    np_rng = np.random.default_rng(SYNTHETIC_SEED)
    if day_date is None:
        day_date = date.today()
    profiles = _make_employee_profiles(rng, np_rng)
    profile = profiles.get(employee_id, profiles[f"EMP{FIRST_EMP_ID}"])
    return _generate_day(employee_id, day_date, profile, np_rng, rng,
                         is_anomaly=False, noisy=False)
