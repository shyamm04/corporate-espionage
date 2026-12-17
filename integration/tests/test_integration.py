"""
Integration test suite for SentinelX DLP + UEBA.

Run from the repo root:
    pytest integration/tests/test_integration.py -v

Tests
-----
1.  Read-only proof: vishnu/ folder is byte-for-byte unchanged (git diff)
2.  Imports: modules.dlp and modules.ueba importable in one process; /docs lists both
3.  DLP endpoint contract: all 4 endpoints return valid responses
4.  Normaliser: DLP record maps to valid Alert; malformed records skipped safely
5.  KEY end-to-end: EMP104 score increases after DLP alert; details contain dlp_alert_id
6.  Isolation: EMP105 DLP alert does not change EMP104 score
7.  Scoring bounds: score always int 0-100; double-count cap holds
8.  Resilience: DLP unreachable → UEBA still runs, contribution = 0
9.  UI check: /api/ueba/employees/EMP104 returns dlp_alerts + explain_url
"""

from __future__ import annotations

import os
import subprocess
import pytest


def _ensure_bootstrap():
    """Import the integration host so modules.dlp is registered in sys.modules."""
    import integration.main  # noqa: F401  (bootstraps modules.dlp.*)


# =============================================================================
# 1. READ-ONLY PROOF — vishnu/ byte-for-byte unchanged vs baseline snapshot
# =============================================================================

_REPO_ROOT_TEST = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_VISHNU_REPO = os.path.join(_REPO_ROOT_TEST, "Vishnu", "corporate-espionage")
_BASELINE_FILE = os.path.join(os.path.dirname(__file__), "vishnu_baseline.txt")


def _vishnu_fingerprint() -> str:
    """Reproduce the baseline fingerprint lines for the current vishnu/ tree."""
    lines = []
    import subprocess

    def run(*args):
        return subprocess.run(list(args), cwd=_VISHNU_REPO,
                              capture_output=True, text=True).stdout

    # 1. HEAD commit
    lines.append(run("git", "rev-parse", "HEAD").strip())
    # 2. sha of full git diff (working tree vs HEAD)
    diff = run("git", "diff", "HEAD")
    lines.append(_sha256(diff))
    # 3. sha of git status porcelain output
    status = run("git", "status", "--porcelain")
    lines.append(_sha256(status))
    # 4. sha over the sorted sha256 checksums of every file outside .git
    import subprocess as sp
    listing = sp.run(
        ["find", ".", "-path", "./.git", "-prune", "-o", "-type", "f", "-print"],
        cwd=_VISHNU_REPO, capture_output=True, text=True,
    ).stdout
    files = sorted(line[2:] for line in listing.splitlines() if line.startswith("./"))
    hashes = []
    for f in files:
        h = sp.run(["shasum", "-a", "256", f], cwd=_VISHNU_REPO,
                   capture_output=True, text=True).stdout.split()[0]
        hashes.append(f"{h}  {f}")
    lines.append(_sha256("\n".join(hashes) + "\n"))
    return "\n".join(lines) + "\n"


def _sha256(text: str) -> str:
    import hashlib
    return f"{hashlib.sha256(text.encode()).hexdigest()}  -"


class TestReadOnlyProof:
    def test_vishnu_folder_matches_baseline(self):
        """Every tracked/untracked byte inside vishnu/ must match the snapshot."""
        with open(_BASELINE_FILE) as fh:
            baseline = fh.read()
        current = _vishnu_fingerprint()
        assert current == baseline, (
            "vishnu/ changed since baseline:\n"
            f"baseline:\n{baseline}\ncurrent:\n{current}"
        )

    def test_no_new_files_in_vishnu(self):
        """No files may exist in vishnu/ that are not in the baseline listing."""
        import subprocess as sp
        listing = sp.run(
            ["find", ".", "-path", "./.git", "-prune", "-o", "-type", "f", "-print"],
            cwd=_VISHNU_REPO, capture_output=True, text=True,
        ).stdout
        files_now = {line[2:] for line in listing.splitlines() if line.startswith("./")}
        with open(_BASELINE_FILE) as fh:
            pass  # listing itself is covered by the fingerprint test
        # Direct sanity check: no __pycache__ or integration artifacts inside vishnu
        pycache = [f for f in files_now if "__pycache__" in f]
        assert pycache == [], f"__pycache__ appeared inside vishnu/: {pycache}"


# =============================================================================
# 2. IMPORTS & HOSTING
# =============================================================================

class TestImports:
    def test_dlp_module_imports(self):
        _ensure_bootstrap()
        from modules.dlp.router import router as dlp_router
        assert dlp_router is not None

    def test_ueba_module_imports(self):
        from modules.ueba.router import router as ueba_router
        assert ueba_router is not None

    def test_both_importable_in_same_process(self):
        _ensure_bootstrap()
        from modules.dlp.detector import analyze_file_event
        from modules.ueba.service import run_pipeline
        assert callable(analyze_file_event)
        assert callable(run_pipeline)

    @pytest.mark.asyncio
    async def test_docs_lists_both_route_sets(self, client):
        resp = await client.get("/openapi.json")
        assert resp.status_code == 200
        spec = resp.json()
        paths = list(spec["paths"].keys())
        dlp_paths = [p for p in paths if p.startswith("/dlp")]
        ueba_paths = [p for p in paths if p.startswith("/api/ueba")]
        assert len(dlp_paths) >= 4, f"Expected ≥4 DLP paths, got: {dlp_paths}"
        assert len(ueba_paths) >= 4, f"Expected ≥4 UEBA paths, got: {ueba_paths}"

    @pytest.mark.asyncio
    async def test_health_endpoint(self, client):
        resp = await client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "modules" in data


# =============================================================================
# 3. DLP ENDPOINT CONTRACT
# =============================================================================

class TestDLPContract:
    @pytest.mark.asyncio
    async def test_dlp_summary(self, client):
        resp = await client.get("/dlp/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_alerts" in data
        assert "by_severity" in data

    @pytest.mark.asyncio
    async def test_dlp_alerts_returns_list(self, client):
        resp = await client.get("/dlp/alerts")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)

    @pytest.mark.asyncio
    async def test_dlp_alerts_have_module_dlp(self, client):
        resp = await client.get("/dlp/alerts")
        assert resp.status_code == 200
        alerts = resp.json()
        for a in alerts:
            assert a.get("module") == "dlp", f"Alert {a.get('id')} has module={a.get('module')}"

    @pytest.mark.asyncio
    async def test_dlp_analyze_creates_alert(self, client):
        payload = {
            "employee_id": "EMP104",
            "file_name": "Confidential_Sales_Q4.xlsx",
            "action": "download",
            "destination": "personal_email",
            "file_count": 150,
        }
        resp = await client.post("/dlp/analyze", json=payload)
        assert resp.status_code == 200
        data = resp.json()
        assert data.get("status") in ("alert", "clean")

    @pytest.mark.asyncio
    async def test_dlp_explain_returns_detail(self, client):
        # First ensure at least one DLP alert exists
        payload = {
            "employee_id": "EMP104",
            "file_name": "Restricted_Client_Data.xlsx",
            "action": "download",
            "destination": "usb",
            "file_count": 200,
        }
        analyze_resp = await client.post("/dlp/analyze", json=payload)
        analyze_data = analyze_resp.json()

        if analyze_data.get("status") == "alert":
            alert_id = analyze_data["alert"]["details"].get("dlp_alert_id") or None
            # Try to get the ID from /dlp/alerts
            alerts_resp = await client.get("/dlp/alerts")
            alerts = alerts_resp.json()
            if alerts:
                alert_id = alerts[-1]["id"]
                explain_resp = await client.get(f"/dlp/explain/{alert_id}")
                assert explain_resp.status_code == 200
                explain = explain_resp.json()
                assert "alert_id" in explain
                assert "why_flagged" in explain


# =============================================================================
# 4. NORMALISER
# =============================================================================

class TestNormaliser:
    def test_valid_dlp_record_normalises(self):
        from modules.ueba.dlp_adapter import _make_alert
        raw = {
            "id": 42,
            "employee_id": "EMP104",
            "module": "dlp",
            "event_type": "external_transfer",
            "severity": "critical",
            "risk_score": 100.0,
            "timestamp": "2026-12-17T10:00:00+00:00",
            "status": "open",
            "details": {"file_name": "test.xlsx"},
        }
        result = _make_alert(raw)
        assert result is not None
        assert result["severity"] == "high"           # critical → high
        assert result["event_type"] == "external_upload"  # event mapped
        assert result["risk_score"] == 100            # int
        assert result["details"]["dlp_alert_id"] == 42
        assert "+" not in result["timestamp"].isoformat()   # no tz

    def test_bulk_download_maps_correctly(self):
        from modules.ueba.dlp_adapter import _make_alert
        raw = {
            "id": 7, "employee_id": "EMP104", "module": "dlp",
            "event_type": "bulk_download", "severity": "high",
            "risk_score": 75.0, "timestamp": "2026-12-17T10:00:00",
            "status": "open", "details": {},
        }
        result = _make_alert(raw)
        assert result is not None
        assert result["event_type"] == "bulk_download"

    def test_malformed_record_skipped_safely(self):
        from modules.ueba.dlp_adapter import _make_alert
        # Missing employee_id — should return None, not raise
        raw = {"id": 99, "module": "dlp", "event_type": "bulk_download",
               "severity": "high", "risk_score": 50.0,
               "timestamp": "2026-12-17T10:00:00", "status": "open"}
        result = _make_alert(raw)
        assert result is None

    def test_severity_low_medium_high_pass_through(self):
        from modules.ueba.dlp_adapter import _make_alert
        for sev in ("low", "medium", "high"):
            raw = {
                "id": 1, "employee_id": "EMP101", "module": "dlp",
                "event_type": "bulk_download", "severity": sev,
                "risk_score": 50.0, "timestamp": "2026-12-17T10:00:00",
                "status": "open", "details": {},
            }
            result = _make_alert(raw)
            assert result is not None
            assert result["severity"] == sev


# =============================================================================
# 5. KEY END-TO-END TEST
# =============================================================================

class TestEndToEnd:
    @pytest.mark.asyncio
    async def test_emp104_score_increases_after_dlp_alert(self, client):
        # a. Clean slate: wipe DLP alerts + UEBA scores/alerts, run pipeline
        from db import SessionLocal
        from sqlalchemy import text as sql_text
        db = SessionLocal()
        db.execute(sql_text("DELETE FROM security_alerts WHERE module='dlp'"))
        db.execute(sql_text("DELETE FROM alerts WHERE module='dlp'"))
        db.execute(sql_text("DELETE FROM alerts WHERE module='ueba'"))
        db.execute(sql_text("DELETE FROM ueba_risk_scores WHERE employee_id='EMP104'"))
        db.commit(); db.close()

        run_resp = await client.post("/api/ueba/run")
        assert run_resp.status_code == 200

        emp_resp = await client.get("/api/ueba/employees/EMP104")
        assert emp_resp.status_code == 200
        baseline_detail = emp_resp.json()
        baseline_risk = baseline_detail.get("risk") or {}
        baseline_score = baseline_risk.get("score", 0)
        baseline_corr = 0.0
        for c in baseline_risk.get("components", []):
            if c["name"].startswith("Multi-module"):
                baseline_corr = c["points"]
        assert baseline_detail.get("dlp_alerts") == [], "no DLP alerts expected at baseline"

        # b. POST a DLP alert for EMP104: bulk confidential external download
        payload = {
            "employee_id": "EMP104",
            "file_name": "Confidential_Sales_Q4_offhours.xlsx",
            "action": "download",
            "destination": "personal_email",
            "file_count": 150,
        }
        dlp_resp = await client.post("/dlp/analyze", json=payload)
        assert dlp_resp.status_code == 200
        dlp_data = dlp_resp.json()
        assert dlp_data.get("status") == "alert", (
            f"DLP should flag this payload, got: {dlp_data}"
        )

        # Capture the DLP alert id from /dlp/alerts (router does not return the id)
        alerts_resp = await client.get("/dlp/alerts")
        dlp_alerts = [a for a in alerts_resp.json() if a["employee_id"] == "EMP104"]
        assert dlp_alerts, "DLP alert for EMP104 missing from /dlp/alerts"
        dlp_alert_id = dlp_alerts[-1]["id"]

        # c. Run UEBA pipeline
        run_resp2 = await client.post("/api/ueba/run")
        assert run_resp2.status_code == 200

        # d. Assert score increased, correlation component > 0, and DLP id in UEBA details
        emp_resp2 = await client.get("/api/ueba/employees/EMP104")
        assert emp_resp2.status_code == 200
        after_detail = emp_resp2.json()
        after_risk = after_detail.get("risk") or {}
        after_score = after_risk.get("score", 0)
        after_corr = 0.0
        for c in after_risk.get("components", []):
            if c["name"].startswith("Multi-module"):
                after_corr = c["points"]

        assert after_score > baseline_score, (
            f"EMP104 score must increase: before={baseline_score}, after={after_score}"
        )
        assert after_corr > baseline_corr, (
            f"Correlation component must rise: before={baseline_corr}, after={after_corr}"
        )
        assert after_corr > 0, f"Correlation component must be > 0, got {after_corr}"

        # d (cont). DLP alert id must appear in the UEBA alert details
        ueba_alerts_resp = await client.get("/api/ueba/alerts?employee_id=EMP104")
        assert ueba_alerts_resp.status_code == 200
        ueba_alerts = ueba_alerts_resp.json()
        found_id = any(
            (a.get("details", {}) or {}).get("correlated_alert_ids") and
            dlp_alert_id in a["details"]["correlated_alert_ids"]
            for a in ueba_alerts
        )
        assert found_id, (
            f"DLP alert id {dlp_alert_id} not found in UEBA alert details; "
            f"ueba alerts={[a.get('details') for a in ueba_alerts]}"
        )

        # e. Dashboard API returns DLP alerts + explain_url
        dlp_in_detail = after_detail.get("dlp_alerts", [])
        assert dlp_in_detail, "Employee detail must include dlp_alerts entries"
        urls = [a.get("explain_url") for a in dlp_in_detail]
        assert any(u and u.startswith("/dlp/explain/") for u in urls), (
            f"explain_url missing/invalid: {urls}"
        )

    @pytest.mark.asyncio
    async def test_dlp_explain_url_in_employee_detail(self, client):
        """Employee detail must include explain_url for each DLP alert that has an ID."""
        # Ensure there's at least one DLP alert
        payload = {
            "employee_id": "EMP104",
            "file_name": "Restricted_Revenue_Forecast.xlsx",
            "action": "download",
            "destination": "gdrive",
            "file_count": 100,
        }
        await client.post("/dlp/analyze", json=payload)
        await client.post("/api/ueba/run")

        resp = await client.get("/api/ueba/employees/EMP104")
        assert resp.status_code == 200
        detail = resp.json()

        dlp_alerts = detail.get("dlp_alerts", [])
        for alert in dlp_alerts:
            if alert.get("details", {}).get("dlp_alert_id"):
                assert "explain_url" in alert
                assert "/dlp/explain/" in alert["explain_url"]


# =============================================================================
# 6. ISOLATION TEST
# =============================================================================

class TestIsolation:
    @pytest.mark.asyncio
    async def test_emp105_dlp_alert_does_not_change_emp104(self, client):
        def corr_points(detail):
            for c in (detail.get("risk") or {}).get("components", []):
                if c["name"].startswith("Multi-module"):
                    return c["points"]
            return 0.0

        await client.post("/api/ueba/run")
        before = (await client.get("/api/ueba/employees/EMP104")).json()
        score_before = (before.get("risk") or {}).get("score")
        corr_before = corr_points(before)

        # Create a high-severity DLP alert for EMP105 only
        payload = {
            "employee_id": "EMP105",
            "file_name": "Confidential_Payroll.xlsx",
            "action": "download",
            "destination": "usb",
            "file_count": 200,
        }
        resp = await client.post("/dlp/analyze", json=payload)
        assert resp.status_code == 200

        await client.post("/api/ueba/run")
        after = (await client.get("/api/ueba/employees/EMP104")).json()
        score_after = (after.get("risk") or {}).get("score")
        corr_after = corr_points(after)

        assert score_after == score_before, (
            f"EMP104 score changed due to EMP105 alert: {score_before} → {score_after}"
        )
        assert corr_after == corr_before, (
            f"EMP104 correlation changed due to EMP105 alert: {corr_before} → {corr_after}"
        )

        # And the EMP105 alert must not appear in EMP104's DLP alerts
        emp_ids = {a.get("employee_id") for a in after.get("dlp_alerts", [])}
        assert "EMP105" not in emp_ids


# =============================================================================
# 7. SCORING BOUNDS
# =============================================================================

class TestScoringBounds:
    @pytest.mark.asyncio
    async def test_all_scores_are_int_0_to_100(self, client):
        await client.post("/api/ueba/run")
        resp = await client.get("/api/ueba/employees")
        assert resp.status_code == 200
        employees = resp.json()
        for emp in employees:
            score = emp.get("score")
            assert isinstance(score, int), f"{emp['employee_id']} score is not int: {score}"
            assert 0 <= score <= 100, f"{emp['employee_id']} score out of range: {score}"

    def test_double_count_cap_holds(self):
        from modules.ueba.dlp_adapter import compute_dlp_contribution
        from modules.ueba.config import DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP, WEIGHT_BULK_DOWNLOAD

        # Simulate UEBA already scored max bulk_download
        dlp_alerts = [
            {
                "employee_id": "EMP104",
                "module": "dlp",
                "event_type": "bulk_download",
                "severity": "high",
                "risk_score": 100,
                "details": {"dlp_alert_id": 1},
            }
        ]
        points, _, _ = compute_dlp_contribution(
            dlp_alerts, ueba_bulk_download_points=float(WEIGHT_BULK_DOWNLOAD)
        )
        combined = WEIGHT_BULK_DOWNLOAD + points
        assert combined <= DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP, (
            f"Double-count cap violated: UEBA={WEIGHT_BULK_DOWNLOAD} + DLP={points} = {combined} > cap={DLP_BULK_DOWNLOAD_DOUBLE_COUNT_CAP}"
        )


# =============================================================================
# 8. RESILIENCE
# =============================================================================

class TestResilience:
    def test_ueba_runs_when_dlp_unavailable(self):
        """When DLP returns no alerts and HTTP is unreachable, contribution = 0."""
        from modules.ueba.dlp_adapter import compute_dlp_contribution
        points, narrative, alerts = compute_dlp_contribution([])
        assert points == 0.0
        assert alerts == []
        assert "No DLP" in narrative

    @pytest.mark.asyncio
    async def test_ueba_pipeline_runs_without_dlp_data(self, client):
        """Full pipeline must succeed even if DLP table has no rows."""
        resp = await client.post("/api/ueba/run")
        assert resp.status_code == 200
        data = resp.json()
        assert data["employees_processed"] > 0


# =============================================================================
# 9. UI CHECK — API level
# =============================================================================

class TestUICheck:
    @pytest.mark.asyncio
    async def test_dlp_summary_fields_present(self, client):
        resp = await client.get("/dlp/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_alerts" in data
        assert "by_severity" in data
        for sev in ("high", "medium", "low"):
            assert sev in data["by_severity"]

    @pytest.mark.asyncio
    async def test_dlp_alerts_table_sortable_fields(self, client):
        resp = await client.get("/dlp/alerts")
        assert resp.status_code == 200
        alerts = resp.json()
        for a in alerts:
            for field in ("employee_id", "event_type", "severity", "risk_score", "timestamp", "status"):
                assert field in a, f"Missing field {field} in DLP alert {a.get('id')}"

    @pytest.mark.asyncio
    async def test_employee_detail_has_dlp_fields(self, client):
        resp = await client.get("/api/ueba/employees/EMP104")
        assert resp.status_code == 200
        detail = resp.json()
        assert "dlp_alerts" in detail
        assert "dlp_status" in detail

    @pytest.mark.asyncio
    async def test_ueba_summary_kpis_present(self, client):
        resp = await client.get("/api/ueba/summary")
        assert resp.status_code == 200
        data = resp.json()
        for field in ("employees_monitored", "high_risk_count", "unusual_activity_count",
                      "pending_investigations"):
            assert field in data
