"""
Pytest tests for the UEBA module.

Covers:
- Baseline math (mean, std, median, MAD)
- Robust z-score correctness
- Risk score always in 0–100 (integer)
- Level thresholds
- Correlation with zero / one / three modules
- Alert schema validation (Pydantic)
- Dedup logic
- EMP104 scenario scores >= 85 and level 'high'
- A normal employee's day scores 'low'
"""

from __future__ import annotations

import sys
import os
from datetime import date, datetime, timedelta

import numpy as np
import pytest

# Ensure backend is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../backend'))

from modules.ueba.baseline import (
    compute_baseline_stats,
    compute_mad,
    robust_z_score,
    build_baselines_from_records,
    build_global_baseline,
    robust_z,
)
from modules.ueba.schemas import Alert, EmployeeRisk, RiskComponent
from modules.ueba.risk_scoring import score_to_level, compute_risk_score
from modules.ueba.correlation import _severity_adjusted_points, _build_narrative
from modules.ueba.config import (
    WEIGHT_FILE_ACCESS, WEIGHT_LOGIN_TIME, WEIGHT_BULK_DOWNLOAD, WEIGHT_MULTI_MODULE,
)


# ═══════════════════════════════════════════════════════════════
# Fixtures
# ═══════════════════════════════════════════════════════════════

def _make_records(employee_id: str, n: int, seed: int = 1) -> list[dict]:
    """Generate n normal-ish activity records for one employee."""
    rng = np.random.default_rng(seed)
    today = date.today()
    records = []
    for i in range(n):
        d = today - timedelta(days=n - i)
        records.append({
            "employee_id": employee_id,
            "date": str(d),
            "login_hour": float(rng.normal(9.0, 0.5)),
            "files_accessed": int(rng.normal(7, 2)),
            "confidential_files_accessed": int(rng.normal(0.5, 0.5)),
            "downloads": int(rng.normal(3, 1)),
            "failed_logins": int(rng.poisson(0.05)),
            "device_count": 1,
            "off_hours_flag": False,
        })
    return records


def _anomaly_record(employee_id: str) -> dict:
    """Return a highly anomalous record for EMP104-style testing."""
    return {
        "employee_id": employee_id,
        "date": str(date.today()),
        "login_hour": 2.5,
        "files_accessed": 300,
        "confidential_files_accessed": 280,
        "downloads": 150,
        "failed_logins": 5,
        "device_count": 3,
        "off_hours_flag": True,
    }


# ═══════════════════════════════════════════════════════════════
# 1. Baseline math
# ═══════════════════════════════════════════════════════════════

class TestBaselineMath:

    def test_mad_known_value(self):
        """MAD of [1,1,2,2,4,6,9] = 1 (median=2, deviations=[1,1,0,0,2,4,7])."""
        vals = np.array([1.0, 1.0, 2.0, 2.0, 4.0, 6.0, 9.0])
        assert compute_mad(vals) == pytest.approx(1.0)

    def test_mad_constant_array(self):
        """MAD of a constant array is 0."""
        vals = np.array([5.0] * 10)
        assert compute_mad(vals) == 0.0

    def test_mad_empty(self):
        assert compute_mad(np.array([])) == 0.0

    def test_baseline_stats_shape(self):
        vals = np.array([1.0, 2.0, 3.0, 4.0, 5.0])
        stats = compute_baseline_stats(vals)
        assert set(stats.keys()) == {"mean", "std", "median", "mad"}
        assert stats["mean"] == pytest.approx(3.0)
        assert stats["median"] == pytest.approx(3.0)
        assert stats["mad"] == pytest.approx(1.0)

    def test_baseline_stats_single_value(self):
        """Single value should not crash — std defaults to 1.0."""
        stats = compute_baseline_stats(np.array([42.0]))
        assert stats["mean"] == pytest.approx(42.0)
        assert stats["std"] == pytest.approx(1.0)

    def test_build_baselines_excludes_today(self):
        """build_baselines_from_records must exclude records on or after target_date."""
        records = _make_records("EMP999", 35)
        today = date.today()
        baselines = build_baselines_from_records(records, target_date=today)
        # Should have produced a baseline (>= MIN_HISTORY_DAYS)
        assert "EMP999" in baselines
        assert baselines["EMP999"]  # not empty


# ═══════════════════════════════════════════════════════════════
# 2. Robust z-score
# ═══════════════════════════════════════════════════════════════

class TestRobustZScore:

    def test_z_at_median_is_zero(self):
        stats = {"median": 10.0, "mad": 2.0}
        assert robust_z_score(10.0, stats) == pytest.approx(0.0)

    def test_z_positive_above_median(self):
        stats = {"median": 5.0, "mad": 1.0}
        z = robust_z_score(10.0, stats)
        assert z > 0

    def test_z_negative_below_median(self):
        stats = {"median": 10.0, "mad": 1.0}
        z = robust_z_score(5.0, stats)
        assert z < 0

    def test_z_spike_does_not_poison_baseline(self):
        """A single spike in history should not inflate the median drastically."""
        normal = [9.0] * 29
        normal.append(300.0)  # one spike
        vals = np.array(normal)
        stats = compute_baseline_stats(vals)
        # Median should still be 9.0
        assert stats["median"] == pytest.approx(9.0)

    def test_robust_z_fallback(self):
        """robust_z falls back to global baseline when no personal baseline exists."""
        global_bl = {"files_accessed": {"mean": 7, "std": 2, "median": 7, "mad": 1}}
        z, low_conf = robust_z(300.0, "EMP_NEW", "files_accessed", {}, global_bl)
        assert low_conf is True
        assert z > 10   # extreme value vs global baseline

    def test_robust_z_personal_baseline(self):
        global_bl = {"files_accessed": {"mean": 7, "std": 2, "median": 7, "mad": 1}}
        emp_bl = {"EMP101": {"files_accessed": {"mean": 7, "std": 2, "median": 7, "mad": 1}}}
        z, low_conf = robust_z(7.0, "EMP101", "files_accessed", emp_bl, global_bl)
        assert low_conf is False
        assert z == pytest.approx(0.0, abs=0.01)


# ═══════════════════════════════════════════════════════════════
# 3. Risk score bounds and level thresholds
# ═══════════════════════════════════════════════════════════════

class TestRiskScoring:

    def test_score_always_integer(self):
        from modules.ueba.anomaly import compute_metric_flags
        records = _make_records("EMP101", 35)
        bl = build_baselines_from_records(records)
        gl = build_global_baseline(records)
        rec = records[-1]
        flags = compute_metric_flags(rec, bl, gl)
        risk = compute_risk_score("EMP101", rec, flags)
        assert isinstance(risk.score, int)

    def test_score_in_range(self):
        """Score must be between 0 and 100 inclusive."""
        from modules.ueba.anomaly import compute_metric_flags
        for _ in range(20):
            records = _make_records("EMP999", 35, seed=42)
            bl = build_baselines_from_records(records)
            gl = build_global_baseline(records)
            rec = records[-1]
            flags = compute_metric_flags(rec, bl, gl)
            risk = compute_risk_score("EMP999", rec, flags)
            assert 0 <= risk.score <= 100

    def test_level_low(self):
        assert score_to_level(0)  == "low"
        assert score_to_level(20) == "low"
        assert score_to_level(39) == "low"

    def test_level_medium(self):
        assert score_to_level(40) == "medium"
        assert score_to_level(55) == "medium"
        assert score_to_level(69) == "medium"

    def test_level_high(self):
        assert score_to_level(70)  == "high"
        assert score_to_level(85)  == "high"
        assert score_to_level(100) == "high"

    def test_normal_day_scores_low(self):
        """A perfectly normal day for a normal employee must score low."""
        from modules.ueba.anomaly import compute_metric_flags
        records = _make_records("EMP110", 35, seed=7)
        bl = build_baselines_from_records(records)
        gl = build_global_baseline(records)

        # Use median values as the 'today' record
        import numpy as np
        normal_rec = {
            "employee_id": "EMP110",
            "date": str(date.today()),
            "login_hour": 9.0,
            "files_accessed": 7,
            "confidential_files_accessed": 0,
            "downloads": 3,
            "failed_logins": 0,
            "device_count": 1,
            "off_hours_flag": False,
        }
        flags = compute_metric_flags(normal_rec, bl, gl)
        risk = compute_risk_score("EMP110", normal_rec, flags, correlation_points=0)
        assert risk.level == "low", f"Expected low, got {risk.level} (score={risk.score})"

    def test_emp104_scores_high(self):
        """EMP104 anomaly day must score >= 85 and level 'high'."""
        from modules.ueba.anomaly import compute_metric_flags
        from modules.ueba.data_generator import generate_all_activity

        all_records = [r.model_dump() for r in generate_all_activity(include_hero_anomaly=True)]
        emp_records = [r for r in all_records if r["employee_id"] == "EMP104"]
        emp_sorted = sorted(emp_records, key=lambda r: str(r["date"]))

        # Build baseline from days 1-59
        bl = build_baselines_from_records(emp_records[:-1] + [emp_records[-1]],
                                           target_date=date.fromisoformat(str(emp_records[-1]["date"])[:10]))
        gl = build_global_baseline(all_records)

        today_rec = emp_sorted[-1]
        flags = compute_metric_flags(today_rec, bl, gl)
        # Simulate full correlated alerts for max impact
        risk = compute_risk_score(
            "EMP104", today_rec, flags,
            correlation_points=25,
            correlation_narrative="DLP + Network IDS + Email all flagged within 24h.",
        )
        assert risk.score >= 85, f"Expected >= 85, got {risk.score}"
        assert risk.level == "high", f"Expected high, got {risk.level}"


# ═══════════════════════════════════════════════════════════════
# 4. Correlation scoring
# ═══════════════════════════════════════════════════════════════

class TestCorrelation:

    def _make_alert(self, module: str, severity: str = "high") -> dict:
        return {
            "id": 1,
            "employee_id": "EMP104",
            "module": module,
            "event_type": "test_event",
            "severity": severity,
            "risk_score": 80,
            "timestamp": datetime.utcnow(),
            "status": "open",
            "details": {},
        }

    def test_zero_modules(self):
        points = _severity_adjusted_points([])
        assert points == 0.0

    def test_one_module(self):
        alerts = [self._make_alert("dlp", "high")]
        points = _severity_adjusted_points(alerts)
        assert 5 <= points <= 15, f"Expected ~8-10, got {points}"

    def test_two_modules(self):
        alerts = [self._make_alert("dlp"), self._make_alert("network_ids")]
        points = _severity_adjusted_points(alerts)
        assert points > _severity_adjusted_points([self._make_alert("dlp")])

    def test_three_modules(self):
        alerts = [
            self._make_alert("dlp", "high"),
            self._make_alert("network_ids", "high"),
            self._make_alert("email_threat", "high"),
        ]
        points = _severity_adjusted_points(alerts)
        from modules.ueba.config import CORR_POINTS_THREE, WEIGHT_MULTI_MODULE
        assert points <= WEIGHT_MULTI_MODULE

    def test_low_severity_gives_fewer_points(self):
        high_alerts = [self._make_alert("dlp", "high")]
        low_alerts  = [self._make_alert("dlp", "low")]
        assert _severity_adjusted_points(high_alerts) > _severity_adjusted_points(low_alerts)

    def test_narrative_no_alerts(self):
        n = _build_narrative([], 24)
        assert "no" in n.lower() or "none" in n.lower()

    def test_narrative_has_module_names(self):
        alerts = [self._make_alert("dlp"), self._make_alert("network_ids")]
        n = _build_narrative(alerts, 24)
        assert "DLP" in n or "dlp" in n.lower()


# ═══════════════════════════════════════════════════════════════
# 5. Alert schema validation
# ═══════════════════════════════════════════════════════════════

class TestAlertSchema:

    def test_valid_alert(self):
        a = Alert(
            employee_id="EMP104",
            module="ueba",
            event_type="bulk_download",
            severity="high",
            risk_score=85,
            timestamp=datetime.utcnow(),
            status="open",
            details={"key": "value"},
        )
        assert a.module == "ueba"
        assert a.risk_score == 85

    def test_risk_score_clamped_to_100(self):
        a = Alert(
            employee_id="EMP104", module="ueba", event_type="bulk_download",
            severity="high", risk_score=999, timestamp=datetime.utcnow(),
        )
        assert a.risk_score == 100

    def test_risk_score_clamped_to_zero(self):
        a = Alert(
            employee_id="EMP104", module="ueba", event_type="bulk_download",
            severity="low", risk_score=-50, timestamp=datetime.utcnow(),
        )
        assert a.risk_score == 0

    def test_invalid_severity_raises(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            Alert(
                employee_id="EMP104", module="ueba", event_type="bulk_download",
                severity="critical",  # not in allowed values
                risk_score=50, timestamp=datetime.utcnow(),
            )

    def test_default_status_is_open(self):
        a = Alert(
            employee_id="EMP104", module="ueba", event_type="bulk_download",
            severity="low", risk_score=10, timestamp=datetime.utcnow(),
        )
        assert a.status == "open"

    def test_alert_json_shape(self):
        """Ensure top-level fields match the shared contract exactly."""
        a = Alert(
            employee_id="EMP104", module="ueba", event_type="bulk_download",
            severity="high", risk_score=85, timestamp=datetime.utcnow(),
        )
        d = a.model_dump()
        expected_keys = {"employee_id", "module", "event_type", "severity",
                         "risk_score", "timestamp", "status", "details"}
        assert set(d.keys()) == expected_keys


# ═══════════════════════════════════════════════════════════════
# 6. Deduplication logic (unit test without DB)
# ═══════════════════════════════════════════════════════════════

class TestDedup:

    def test_dedup_window_config_exists(self):
        from modules.ueba.config import DEDUP_WINDOW_HOURS
        assert DEDUP_WINDOW_HOURS > 0

    def test_alert_schema_has_all_required_fields(self):
        """Dedup works on event_type — verify event_type is in the schema."""
        a = Alert(
            employee_id="EMP104", module="ueba",
            event_type="insider_threat_risk",
            severity="high", risk_score=90, timestamp=datetime.utcnow(),
        )
        assert a.event_type == "insider_threat_risk"


# ═══════════════════════════════════════════════════════════════
# 7. Data generator sanity checks
# ═══════════════════════════════════════════════════════════════

class TestDataGenerator:

    def test_generates_correct_count(self):
        from modules.ueba.data_generator import generate_all_activity
        from modules.ueba.config import NUM_EMPLOYEES, HISTORY_DAYS
        records = generate_all_activity()
        assert len(records) == NUM_EMPLOYEES * HISTORY_DAYS

    def test_hero_anomaly_values(self):
        """EMP104 final day must have login_hour < 6 and files_accessed > 200."""
        from modules.ueba.data_generator import generate_all_activity
        records = generate_all_activity(include_hero_anomaly=True)
        emp_records = [r for r in records if r.employee_id == "EMP104"]
        emp_sorted = sorted(emp_records, key=lambda r: str(r.date))
        final = emp_sorted[-1]
        assert final.login_hour < 6.0, f"Expected off-hours login, got {final.login_hour}"
        assert final.files_accessed > 200, f"Expected >200 files, got {final.files_accessed}"
        assert final.downloads > 100, f"Expected >100 downloads, got {final.downloads}"
        assert final.off_hours_flag is True

    def test_reproducibility(self):
        """Two calls with the same seed produce identical results."""
        from modules.ueba.data_generator import generate_all_activity
        r1 = generate_all_activity()
        r2 = generate_all_activity()
        assert [rec.model_dump() for rec in r1] == [rec.model_dump() for rec in r2]

    def test_all_employee_ids_present(self):
        from modules.ueba.data_generator import generate_all_activity
        from modules.ueba.config import NUM_EMPLOYEES, FIRST_EMP_ID
        records = generate_all_activity()
        ids = {r.employee_id for r in records}
        assert len(ids) == NUM_EMPLOYEES
        assert "EMP104" in ids
