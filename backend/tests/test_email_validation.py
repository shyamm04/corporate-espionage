import unittest
import base64
import io
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from openpyxl import Workbook
from PIL import Image

from modules.email_threat.api import (router as email_api_router, EmailIn, SenderCheckIn, UrlIn, analyze,
                                      download_employee_directory_template,
                                      get_employee, inspect_sender, inspect_urls)
from modules.email_threat import access_control
from modules.email_threat.features import (analyze_sender, analyze_urls, extract_features,
                                           employee_id_issue, email_address_error,
                                           parse_raw_email)
from modules.email_threat.image_scan import scan_images
from modules.email_threat.service import _threat_type, analyze_email


class EmailAddressValidationTests(unittest.TestCase):
    def test_accepts_plain_and_display_name_addresses(self):
        self.assertIsNone(email_address_error("analyst@example.com", "Sender"))
        self.assertIsNone(email_address_error("Analyst Team <analyst@example.com>", "Sender"))
        self.assertIsNone(email_address_error("", "Sender"))

    def test_rejects_malformed_addresses(self):
        for address in ("not-an-email", "user@localhost", "user..name@example.com", "@example.com"):
            with self.subTest(address=address):
                self.assertIn("Sender", email_address_error(address, "Sender"))


class SenderImpersonationTests(unittest.TestCase):
    def test_flags_protected_name_sent_from_unapproved_mailbox(self):
        identities = '{"Jane Doe": ["jane.doe@company.example"]}'
        with patch.dict("os.environ", {"SENTINELX_TRUSTED_IDENTITIES": identities}):
            sender = analyze_sender("Jane Doe <jane.doe@gmail.com>")
        self.assertEqual(sender["flags"]["trusted_identity_impersonation"], 1)
        self.assertFalse(sender["authorized_for_identity"])
        self.assertIn("protected identity", sender["notes"][0])

    def test_accepts_protected_name_from_approved_mailbox(self):
        identities = '{"Jane Doe": ["jane.doe@company.example"]}'
        with patch.dict("os.environ", {"SENTINELX_TRUSTED_IDENTITIES": identities}):
            sender = analyze_sender("Jane Doe <jane.doe@company.example>")
        self.assertEqual(sender["flags"]["trusted_identity_impersonation"], 0)
        self.assertTrue(sender["authorized_for_identity"])

    def test_unconfigured_names_are_not_assumed_impersonated(self):
        with patch.dict("os.environ", {"SENTINELX_TRUSTED_IDENTITIES": "{}"}):
            sender = analyze_sender("Jane Doe <jane.doe@gmail.com>")
        self.assertEqual(sender["flags"]["trusted_identity_impersonation"], 0)


class LiveUrlInspectionTests(unittest.TestCase):
    def test_detects_https_and_www_urls_and_flags_bad_indicators(self):
        urls = analyze_urls("See https://safe.example.com and www.micros0ft-secure.xyz/login")
        self.assertEqual(len(urls), 2)
        self.assertEqual(urls[0]["reasons"], [])
        self.assertTrue(urls[1]["reasons"])

    def test_api_never_claims_to_check_remote_reputation(self):
        result = inspect_urls(UrlIn(text="Visit http://example.xyz"))
        self.assertFalse(result["remote_reputation_checked"])
        self.assertEqual(result["suspicious_count"], 1)


class TypoAwareDetectionTests(unittest.TestCase):
    def test_detects_one_character_and_transposed_spam_keyword_typos(self):
        features = extract_features(subject="A free przie congratulaationsx", body="")["features"]
        self.assertGreaterEqual(features["spam_hits"], 1)
        self.assertGreaterEqual(features["spam_typo_hits"], 2)

    def test_spam_typo_plus_exact_signal_overrides_clean_model(self):
        with patch("modules.email_threat.service.predict_proba", return_value=[0.99, 0.01, 0.0]):
            result = analyze_email(subject="Free przie", body="Claim this offer")
        self.assertEqual(result["verdict"], "suspicious")
        self.assertGreaterEqual(result["threat_risk_percent"], 55)
        self.assertTrue(any("misspelled spam" in reason for reason in result["explanation"]))


class RawEmailParsingTests(unittest.TestCase):
    def test_extracts_authentication_result_claims_as_unverified(self):
        raw = ("From: Analyst <analyst@example.test>\n"
               "Subject: Status\n"
               "Authentication-Results: mx.example.test; spf=pass; dkim=fail; dmarc=pass\n"
               "Content-Type: text/plain; charset=utf-8\n\nHello\n")
        parsed = parse_raw_email(raw)
        authentication = parsed["authentication"]
        self.assertTrue(authentication["header_present"])
        self.assertFalse(authentication["verified"])
        self.assertEqual(authentication["claims"][0]["methods"],
                         {"spf": "pass", "dkim": "fail", "dmarc": "pass"})

    def test_rejects_raw_email_above_size_limit(self):
        with self.assertRaisesRegex(ValueError, "2 MB limit"):
            parse_raw_email("x" * (2 * 1024 * 1024 + 1))


class ImageScanTests(unittest.TestCase):
    @staticmethod
    def _png_payload():
        image = Image.new("RGB", (40, 20), "white")
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
        return base64.b64encode(buffer.getvalue()).decode("ascii")

    def test_validates_uploaded_image_and_returns_ocr_status(self):
        result = scan_images([{"filename": "note.png", "data": self._png_payload()}])
        self.assertEqual(result["image_count"], 1)
        self.assertEqual(result["images"][0]["format"], "PNG")
        self.assertIn("status", result["images"][0])
        self.assertIn(result["images"][0]["face_detection"]["status"],
                      {"face_presence_detected", "no_face_detected", "unavailable"})
        self.assertFalse(result["face_detection_is_identification"])

    def test_rejects_non_image_payload(self):
        with self.assertRaisesRegex(ValueError, "not a valid supported image"):
            scan_images([{"filename": "fake.png", "data": base64.b64encode(b"not an image").decode("ascii")}])

    def test_api_merges_image_text_and_reports_embedded_urls(self):
        image_scan = {
            "image_count": 1,
            "ocr_available": True,
            "images": [{"filename": "screenshot.png", "format": "PNG", "width": 40,
                        "height": 20, "status": "Text scanned", "text_found": True}],
            "extracted_text": "Sign in at http://micros0ft-secure.xyz/login",
            "embedded_url_count": 0,
        }
        analyze_result = {"alert": {}, "urls": [], "explanation": []}
        with patch("modules.email_threat.api.scan_images", return_value=image_scan), \
             patch("modules.email_threat.api.analyze_email", return_value=analyze_result) as analyze_mock, \
             patch("modules.email_threat.api.push_alert", return_value=False):
            response = analyze(EmailIn(subject="Check screenshot", images=[{"filename": "screenshot.png", "data": "ignored"}]))
        self.assertIn("micros0ft-secure.xyz", analyze_mock.call_args.args[2])
        self.assertEqual(response["image_scan"]["embedded_url_count"], 1)
        self.assertTrue(response["image_scan"]["embedded_urls"][0]["reasons"])

    def test_api_returns_unverified_authentication_header_claims_from_eml(self):
        raw = ("From: Analyst <analyst@example.test>\n"
               "Subject: Status\n"
               "Authentication-Results: mx.example.test; spf=pass; dkim=pass; dmarc=fail\n"
               "Content-Type: text/plain; charset=utf-8\n\nHello\n")
        result = {"alert": {}, "urls": [], "explanation": []}
        with patch("modules.email_threat.api.analyze_email", return_value=result), \
             patch("modules.email_threat.api.push_alert", return_value=False):
            response = analyze(EmailIn(raw_email=raw))
        self.assertFalse(response["email_authentication"]["verified"])
        self.assertEqual(response["email_authentication"]["claims"][0]["methods"]["dmarc"], "fail")


class ThreatCategoryTests(unittest.TestCase):
    def test_categorizes_multiple_security_signals(self):
        features = {
            "credential_hits": 1,
            "lookalike_domain": 1,
            "display_name_brand_mismatch": 0,
            "trusted_identity_impersonation": 0,
            "risky_attachment": 1,
            "macro_attachment": 0,
            "archive_attachment": 0,
            "reply_to_mismatch": 0,
            "urgency_hits": 1,
            "spam_hits": 0,
        }
        categories = _threat_type("phishing", features, True)
        self.assertIn("Credential phishing", categories)
        self.assertIn("Malware delivery risk", categories)
        self.assertIn("Sender impersonation", categories)
        self.assertIn("Social engineering / urgency", categories)

    def test_trusted_identity_flag_adds_sender_impersonation_category(self):
        features = {
            "credential_hits": 0,
            "lookalike_domain": 0,
            "display_name_brand_mismatch": 0,
            "trusted_identity_impersonation": 1,
            "risky_attachment": 0,
            "macro_attachment": 0,
            "archive_attachment": 0,
            "reply_to_mismatch": 0,
            "urgency_hits": 0,
            "spam_hits": 0,
        }
        self.assertIn("Sender impersonation", _threat_type("suspicious", features, False))

    def test_keeps_spam_as_category_with_other_indicators(self):
        features = {
            "credential_hits": 0,
            "lookalike_domain": 0,
            "display_name_brand_mismatch": 0,
            "trusted_identity_impersonation": 0,
            "risky_attachment": 0,
            "macro_attachment": 0,
            "archive_attachment": 0,
            "reply_to_mismatch": 0,
            "urgency_hits": 0,
            "spam_hits": 2,
        }
        self.assertIn("Spam / unsolicited promotion", _threat_type("suspicious", features, True))

    def test_reports_no_known_indicators_for_legitimate_message(self):
        features = {
            "credential_hits": 0,
            "lookalike_domain": 0,
            "display_name_brand_mismatch": 0,
            "trusted_identity_impersonation": 0,
            "risky_attachment": 0,
            "macro_attachment": 0,
            "archive_attachment": 0,
            "reply_to_mismatch": 0,
            "urgency_hits": 0,
            "spam_hits": 0,
        }
        self.assertEqual(_threat_type("legitimate", features, False), ["No known threat indicators"])


class EmployeeDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name) / "authorized_test_directory.csv"
        self.directory.write_text(
            "employee_id,name,email,department,role,location,status\n"
            "EMP001,Test Person One,person.one@example.test,QA,Tester,Test Office,active\n"
            "EMP002,Test Person Two,person.two@example.test,IT,Analyst,Test Office,active\n",
            encoding="utf-8")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_exact_email_and_employee_id_are_verified(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = analyze_sender("Test Person One <person.one@example.test>", employee_id="EMP001")
        self.assertTrue(result["employee_directory"]["matched"])
        self.assertNotIn("unregistered_employee_sender", result["flags"])

    def test_correct_directory_sender_shows_safe_and_zero_typo_error(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}), \
             patch("modules.email_threat.service.predict_proba", return_value=[0.99, 0.01, 0.0]):
            result = analyze_email(sender="Test Person One <person.one@example.test>",
                                   subject="Meeting notes", body="Please review the agenda.",
                                   employee_id="EMP001")
        self.assertEqual(result["verdict"], "legitimate")
        self.assertEqual(result["threat_risk_percent"], 0)
        self.assertEqual(result["sender_typo_error_percent"], 0)

    def test_small_mailbox_typo_returns_directory_error_percentage(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}), \
             patch("modules.email_threat.service.predict_proba", return_value=[0.99, 0.01, 0.0]):
            result = analyze_email(sender="person.on@example.test", subject="Meeting notes",
                                   body="Please review the agenda.", employee_id="EMP001")
        self.assertEqual(result["verdict"], "suspicious")
        self.assertGreater(result["sender_typo_error_percent"], 0)
        self.assertLess(result["sender_typo_error_percent"], 10)

    def test_one_character_mailbox_change_is_not_trusted(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = analyze_sender("Test Person One <person.on@example.test>", employee_id="EMP001")
        self.assertFalse(result["employee_directory"]["matched"])
        self.assertEqual(result["flags"]["unregistered_employee_sender"], 1)
        self.assertTrue(any("spelling/transposition" in note for note in result["notes"]))

    def test_mailbox_transposition_is_reported_as_likely_typo(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = analyze_sender("person.noe@example.test", employee_id="EMP001")
        self.assertFalse(result["employee_directory"]["matched"])
        self.assertTrue(any("transposition" in note for note in result["notes"]))

    def test_mailbox_extra_character_is_reported_as_likely_typo(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = analyze_sender("person.onee@example.test", employee_id="EMP001")
        self.assertFalse(result["employee_directory"]["matched"])
        self.assertTrue(any("spelling/transposition" in note for note in result["notes"]))

    def test_domain_spelling_change_is_reported_without_revealing_directory_record(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = inspect_sender(SenderCheckIn(
                sender="person.one@exampel.test", employee_id="EMP001"), Response(), {})
        self.assertEqual(result["status"], "review")
        self.assertIn("spelling/transposition", result["message"])
        self.assertNotIn("person.one@example.test", result["message"])

    def test_sender_case_change_is_reported_as_review(self):
        self.directory.write_text(
            "employee_id,name,email\nEMP001,Test Person,Person.One@example.test\n",
            encoding="utf-8")
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = inspect_sender(SenderCheckIn(
                sender="person.one@example.test", employee_id="EMP001"), Response(), {})
        self.assertEqual(result["status"], "review")
        self.assertIn("capitalization differs", result["message"])

    def test_registered_mailbox_with_wrong_employee_id_is_not_trusted(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = analyze_sender("person.one@example.test", employee_id="EMP002")
        self.assertFalse(result["employee_directory"]["matched"])
        self.assertEqual(result["flags"]["unregistered_employee_sender"], 1)

    def test_live_endpoint_does_not_expose_directory_records(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            result = inspect_sender(SenderCheckIn(sender="person.one@example.test",
                                                  employee_id="EMP001"), Response(), {})
        self.assertEqual(result["status"], "verified")
        self.assertNotIn("email", result)
        self.assertNotIn("registered_name", result)

    def test_mailbox_typo_overrides_legitimate_model_to_review(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}), \
             patch("modules.email_threat.service.predict_proba", return_value=[0.90, 0.08, 0.02]):
            result = analyze_email(sender="person.on@example.test", subject="Meeting notes",
                                   body="Please review the agenda.", employee_id="EMP001")
        self.assertEqual(result["verdict"], "suspicious")
        self.assertGreaterEqual(result["risk_score"], 55)
        self.assertIn("Unverified employee sender", result["threat_types"])

    def test_download_endpoint_serves_blank_csv_template(self):
        response = download_employee_directory_template()
        self.assertEqual(response.filename, "employee_directory_template.csv")
        self.assertEqual(Path(response.path).read_text(encoding="utf-8"),
                         "employee_id,name,email,department,role,location,status\n")

    def test_exact_employee_lookup_is_opt_in_and_returns_configured_fields(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory),
                                        "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true"}):
            result = get_employee("EMP001", Response(), {"role": "manager"})
        self.assertEqual(result["source"], "configured_authorized_directory")
        self.assertEqual(result["employee"]["email"], "person.one@example.test")
        self.assertEqual(result["employee"]["name"], "Test Person One")

    def test_employee_lookup_is_disabled_by_default(self):
        with patch.dict("os.environ", {"SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "false"}):
            with self.assertRaises(Exception) as context:
                get_employee("EMP001", Response(), {"role": "manager"})
        self.assertEqual(context.exception.status_code, 404)

    def test_http_employee_lookup_requires_an_approved_session(self):
        app = FastAPI()
        app.include_router(email_api_router)
        client = TestClient(app)
        access_db = Path(self.temp_dir.name) / "access.db"
        env = {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory),
               "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true",
               "SENTINELX_EMPLOYEE_LOOKUP_USERNAME": "designated-manager",
               "SENTINELX_EMPLOYEE_LOOKUP_PASSWORD": "manager-test-password-456"}
        with patch.object(access_control, "ACCESS_DB", access_db), patch.dict("os.environ", env):
            denied = client.get("/api/email_threat/employees/EMP001")
            sender_check_denied = client.post("/api/email_threat/inspect-sender",
                                    json={"sender": "person.one@example.test",
                                        "employee_id": "EMP001"})
            login = client.post("/api/email_threat/auth/login",
                                json={"username": "designated-manager",
                                      "password": "manager-test-password-456"})
            allowed = client.get("/api/email_threat/employees/EMP001")
            sender_check_allowed = client.post("/api/email_threat/inspect-sender",
                                     json={"sender": "person.one@example.test",
                                         "employee_id": "EMP001"})
        client.close()
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(sender_check_denied.status_code, 401)
        self.assertEqual(login.status_code, 200, login.text)
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed.json()["employee"]["employee_id"], "EMP001")
        self.assertEqual(sender_check_allowed.status_code, 200)

    def test_registration_requires_manager_approval_and_limits_user_fields(self):
        app = FastAPI()
        app.include_router(email_api_router)
        client = TestClient(app)
        access_db = Path(self.temp_dir.name) / "access.db"
        env = {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory),
               "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true",
               "SENTINELX_EMPLOYEE_LOOKUP_USERNAME": "designated-manager",
               "SENTINELX_EMPLOYEE_LOOKUP_PASSWORD": "manager-test-password-456"}
        with patch.object(access_control, "ACCESS_DB", access_db), patch.dict("os.environ", env):
            registered = client.post("/api/email_threat/auth/register",
                                     json={"username": "analyst-user", "password": "user-test-password-123"})
            pending_login = client.post("/api/email_threat/auth/login",
                                        json={"username": "analyst-user", "password": "user-test-password-123"})
            manager_login = client.post("/api/email_threat/auth/login",
                                        json={"username": "designated-manager",
                                              "password": "manager-test-password-456"})
            pending = client.get("/api/email_threat/auth/pending-users")
            approved = client.post("/api/email_threat/auth/approve-user",
                                   json={"username": "analyst-user"})
            user_login = client.post("/api/email_threat/auth/login",
                                     json={"username": "analyst-user", "password": "user-test-password-123"})
            user_cannot_approve = client.get("/api/email_threat/auth/pending-users")
            user_details = client.get("/api/email_threat/employees/EMP001")
            manager_logout = client.post("/api/email_threat/auth/logout")
            manager_login = client.post("/api/email_threat/auth/login",
                                        json={"username": "designated-manager",
                                              "password": "manager-test-password-456"})
            manager_details = client.get("/api/email_threat/employees/EMP001")
        client.close()
        self.assertEqual(registered.status_code, 202)
        self.assertEqual(registered.json()["status"], "pending_approval")
        self.assertEqual(pending_login.status_code, 403)
        self.assertEqual(manager_login.status_code, 200)
        self.assertEqual(len(pending.json()["users"]), 1)
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(user_login.status_code, 200)
        self.assertEqual(user_cannot_approve.status_code, 403)
        self.assertEqual(user_details.json()["employee"], {
            "employee_id": "EMP001", "department": "QA", "role": "Tester", "status": "active"})
        self.assertEqual(manager_logout.status_code, 200)
        self.assertEqual(manager_login.status_code, 200)
        self.assertEqual(manager_details.json()["employee"]["name"], "Test Person One")
        self.assertEqual(manager_details.json()["employee"]["email"], "person.one@example.test")

    def test_manager_configuration_keeps_exactly_one_manager(self):
        access_db = Path(self.temp_dir.name) / "access.db"
        app = FastAPI()
        app.include_router(email_api_router)
        client = TestClient(app)
        first_manager = {"SENTINELX_EMPLOYEE_LOOKUP_USERNAME": "first-manager",
                         "SENTINELX_EMPLOYEE_LOOKUP_PASSWORD": "first-manager-password-123"}
        second_manager = {"SENTINELX_EMPLOYEE_LOOKUP_USERNAME": "second-manager",
                          "SENTINELX_EMPLOYEE_LOOKUP_PASSWORD": "second-manager-password-456"}
        with patch.object(access_control, "ACCESS_DB", access_db), patch.dict("os.environ", first_manager):
            first_login = client.post("/api/email_threat/auth/login",
                                      json={"username": "first-manager",
                                            "password": "first-manager-password-123"})
            self.assertEqual(first_login.status_code, 200)
            with patch.dict("os.environ", second_manager):
                second_login = client.post("/api/email_threat/auth/login",
                                           json={"username": "second-manager",
                                                 "password": "second-manager-password-456"})
                self.assertEqual(second_login.status_code, 200)
                old_manager_login = client.post("/api/email_threat/auth/login",
                                                json={"username": "first-manager",
                                                      "password": "first-manager-password-123"})
        client.close()
        self.assertEqual(old_manager_login.status_code, 403)

    def test_employee_lookup_does_not_guess_duplicate_ids(self):
        with self.directory.open("a", encoding="utf-8") as handle:
            handle.write("EMP001,Duplicate,other@example.test,QA,Tester,Test Office,active\n")
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory),
                                        "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true"}):
            with self.assertRaises(Exception) as context:
                get_employee("EMP001", Response(), {"role": "manager"})
        self.assertEqual(context.exception.status_code, 404)

    def test_xlsx_employee_records_map_attached_workbook_headers(self):
        workbook_path = Path(self.temp_dir.name) / "employee_records.xlsx"
        workbook = Workbook()
        sheet = workbook.active
        sheet.append(["EMP ID", "First Name", "Last Name", "Email (Gmail)",
                      "Phone", "Department", "Designation", "Office Location",
                      "Date of Joining", "Employment Type", "Employee Status", "Manager EMP ID"])
        sheet.append(["XLS001", "Taylor", "Example", "taylor@example.test",
                      "5550100", "Security", "Analyst", "North Office",
                      "2024-01-02", "Full-time", "Active", "XLS000"])
        workbook.save(workbook_path)
        workbook.close()

        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(workbook_path),
                                        "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true"}):
            result = get_employee("XLS001", Response(), {"role": "manager"})
        self.assertEqual(result["employee"], {
            "employee_id": "XLS001", "name": "Taylor Example",
            "email": "taylor@example.test", "department": "Security",
            "role": "Analyst", "location": "North Office", "status": "Active",
        })

    def test_employee_id_case_change_returns_case_specific_hint(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            issue = employee_id_issue("emp001")
        self.assertIn("capitalization", issue)

    def test_employee_id_missing_or_extra_character_returns_spelling_hint(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            missing = employee_id_issue("EMP00")
            extra = employee_id_issue("EMP0011")
        self.assertIn("spelling error", missing)
        self.assertIn("check its spelling", extra)

    def test_employee_id_adjacent_transposition_is_reported(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory)}):
            issue = employee_id_issue("EMP010")
        self.assertIn("changed character", issue)

    def test_employee_id_lookup_never_returns_transposition_neighbor(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory),
                                        "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true"}):
            with self.assertRaises(Exception) as context:
                get_employee("EMP010", Response(), {"role": "manager"})
        self.assertEqual(context.exception.status_code, 422)
        self.assertNotIn("Test Person One", context.exception.detail)

    def test_employee_id_lookup_error_does_not_return_nearby_record(self):
        with patch.dict("os.environ", {"SENTINELX_EMPLOYEE_DIRECTORY": str(self.directory),
                                        "SENTINELX_ENABLE_EMPLOYEE_LOOKUP": "true"}):
            with self.assertRaises(Exception) as context:
                get_employee("EMP00", Response(), {"role": "manager"})
        self.assertEqual(context.exception.status_code, 422)
        self.assertNotIn("Test Person One", context.exception.detail)


if __name__ == "__main__":
    unittest.main()
