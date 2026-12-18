import unittest
import importlib
from datetime import datetime
from enum import Enum
from unittest.mock import patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from modules.email_threat import api as api_router
from modules.email_threat.detector import _event_type, analyze_message
from modules.email_threat.router import (AnalyzeEmailIn, _validate_message,
                                         email_alert_summary, get_db,
                                         list_email_alerts, router as email_router)
from modules.email_threat.local_db import Base

email_router_module = importlib.import_module("modules.email_threat.router")


class SharedAlertAdapterTests(unittest.TestCase):
    def test_sqlite_persists_alerts_and_serves_filtered_dashboard_data(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                               poolclass=StaticPool)
        Base.metadata.create_all(engine)
        db = sessionmaker(bind=engine, expire_on_commit=False)()
        app = FastAPI()
        app.include_router(email_router)
        app.include_router(api_router.router)

        def db_dependency():
            yield db

        app.dependency_overrides[get_db] = db_dependency
        client = TestClient(app)
        alert = {
            "employee_id": "EMP101", "module": "email_threat",
            "event_type": "phishing_detected", "severity": "high",
            "risk_score": 77.0, "timestamp": datetime(2026, 12, 18),
            "status": "open", "details": {"verdict": "phishing", "subject": "Review"},
        }
        try:
            with patch.object(email_router_module, "analyze_message", return_value={
                "alert": alert, "risk_score": 77.0,
                "explanation": ["Suspicious URL"],
            }):
                response = client.post("/api/email-threat/analyze",
                                       json={"body": "example", "employee_id": "EMP101"})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["id"], 1)
            self.assertEqual(response.json()["event_type"], "phishing_detected")

            listed = client.get("/email/alerts", params={"severity": "high", "status": "open"})
            self.assertEqual(listed.status_code, 200, listed.text)
            self.assertEqual(len(listed.json()), 1)
            self.assertEqual(listed.json()[0]["employee_id"], "EMP101")
            summary = client.get("/api/email-threat/summary")
            self.assertEqual(summary.status_code, 200, summary.text)
            self.assertEqual(summary.json()["total_alerts"], 1)
            self.assertEqual(summary.json()["by_severity"]["high"], 1)
            self.assertEqual(summary.json()["open"], 1)

            ui_result = {
                "verdict": "suspicious", "risk_score": 62,
                "threat_types": ["Suspicious link"],
                "explanation": ["Suspicious URL flagged"],
                "model_verdict": "legitimate", "confidence": 80,
                "alert": {"details": {"sender": "sender@example.test", "subject": "Review"}},
            }
            with patch.object(api_router, "analyze_email", return_value=ui_result), \
                    patch.object(api_router, "push_alert", return_value=False):
                ui_response = client.post("/api/email_threat/analyze", json={
                    "sender": "sender@example.test", "subject": "Review",
                    "body": "This contains a suspicious URL example.", "employee_id": "EMP101",
                })
            self.assertEqual(ui_response.status_code, 200, ui_response.text)
            self.assertEqual(ui_response.json()["shared_alert"]["employee_id"], "EMP101")
            self.assertEqual(client.get("/email/summary").json()["total_alerts"], 2)

            with patch.object(email_router_module, "analyze_message", return_value={
                "alert": None, "risk_score": 4.0, "explanation": ["No indicators"],
            }):
                clean = client.post("/email/analyze", json={"body": "ordinary content"})
            self.assertEqual(clean.status_code, 200, clean.text)
            self.assertEqual(clean.json()["verdict"], "legitimate")
            self.assertEqual(client.get("/email/summary").json()["total_alerts"], 2)
        finally:
            client.close()
            app.dependency_overrides.clear()
            db.close()
            engine.dispose()

    def test_event_types_use_shared_contract_values(self):
        cases = [
            ({"verdict": "phishing", "threat_types": [], "explanation": []}, "phishing_detected"),
            ({"verdict": "suspicious", "threat_types": ["Suspicious link"],
              "explanation": ["Suspicious URL flagged"]}, "suspicious_url"),
            ({"verdict": "suspicious", "threat_types": ["Sender impersonation"],
              "explanation": []}, "sender_impersonation"),
            ({"verdict": "suspicious", "threat_types": ["Malware delivery risk"],
              "explanation": ["Executable/script attachment: payload.exe"]}, "malicious_attachment"),
            ({"verdict": "suspicious", "threat_types": ["Spam / unsolicited promotion"],
              "explanation": []}, "spam"),
        ]
        for result, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(_event_type(result), expected)

    def test_detector_returns_no_alert_for_clean_message(self):
        with patch("modules.email_threat.detector.analyze_email", return_value={
            "verdict": "legitimate", "risk_score": 8, "threat_types": [],
            "explanation": ["No indicators"], "alert": {"details": {}}
        }):
            result = analyze_message(employee_id="EMP101")
        self.assertTrue(result["clean"])
        self.assertIsNone(result["alert"])

    def test_detector_normalizes_alert_for_shared_schema(self):
        with patch("modules.email_threat.detector.analyze_email", return_value={
            "verdict": "phishing", "risk_score": 91, "threat_types": ["Credential phishing"],
            "explanation": ["URL indicator"], "model_verdict": "suspicious", "confidence": 82.4,
            "alert": {"details": {"sender": "a@example.test", "subject": "Review"}}
        }):
            result = analyze_message(sender="a@example.test", subject="Review", employee_id="EMP101")
        alert = result["alert"]
        self.assertEqual(alert["module"], "email_threat")
        self.assertEqual(alert["employee_id"], "EMP101")
        self.assertEqual(alert["event_type"], "phishing_detected")
        self.assertEqual(alert["severity"], "critical")
        self.assertEqual(alert["status"], "open")
        self.assertIsInstance(alert["timestamp"], datetime)

    def test_requires_content_and_valid_email_addresses(self):
        with self.assertRaises(HTTPException) as empty:
            _validate_message(AnalyzeEmailIn(sender="", subject="", body="",
                                             attachments=[], reply_to="", employee_id="EMP101"))
        self.assertEqual(empty.exception.status_code, 422)
        with self.assertRaises(HTTPException) as malformed:
            _validate_message(AnalyzeEmailIn(sender="bad-address", subject="", body="Message",
                                              attachments=[], reply_to="", employee_id="unknown"))
        self.assertEqual(malformed.exception.status_code, 422)

    def test_router_exposes_required_paths(self):
        paths = {getattr(route, "path", None) for route in email_router.routes}
        self.assertEqual(paths, {
            "/email/analyze", "/email/alerts", "/email/summary",
            "/api/email-threat/analyze", "/api/email-threat/alerts",
            "/api/email-threat/summary",
        })

    def test_alert_list_filters_are_parameterized_and_module_scoped(self):
        class Result:
            def mappings(self):
                return self

            def all(self):
                return []

        class FakeDB:
            def execute(self, query, params):
                self.query = str(query)
                self.params = params
                return Result()

        db = FakeDB()
        since = datetime(2026, 1, 1)
        list_email_alerts(limit=20, severity="high", status="open", employee_id="EMP101",
                  since=since, db=db)
        self.assertIn("WHERE module = :module AND CAST(severity AS TEXT) = :severity AND CAST(status AS TEXT) = :status AND employee_id = :employee_id AND timestamp >= :since", db.query)
        self.assertEqual(db.params, {"module": "email_threat", "limit": 20,
                         "severity": "high", "status": "open",
                         "employee_id": "EMP101", "since": since})

    def test_summary_returns_team_contract_shape(self):
        class Severity(Enum):
            HIGH = "high"

        class Status(Enum):
            OPEN = "open"

        class Result:
            def mappings(self):
                return self

            def all(self):
                return [
                    {"severity": Severity.HIGH, "status": Status.OPEN, "count": 2},
                    {"severity": "low", "status": "resolved", "count": 1},
                ]

        class FakeDB:
            def execute(self, query, params):
                self.params = params
                return Result()

        summary = email_alert_summary(db=FakeDB())
        self.assertEqual(summary, {
            "total_alerts": 3,
            "by_severity": {"critical": 0, "high": 2, "medium": 0, "low": 1},
            "open": 2, "under_investigation": 0, "resolved": 1,
        })

    def test_rejects_reversed_dashboard_date_range(self):
        class FakeDB:
            pass
        with self.assertRaises(HTTPException) as context:
            email_alert_summary(since=datetime(2026, 2, 1), until=datetime(2026, 1, 1), db=FakeDB())
        self.assertEqual(context.exception.status_code, 422)


if __name__ == "__main__":
    unittest.main()
