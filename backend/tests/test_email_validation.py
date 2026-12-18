import unittest
import base64
import io
from unittest.mock import MagicMock, patch

from PIL import Image

from modules.email_threat.api import EmailIn, UrlIn, analyze, inspect_urls
from modules.email_threat.features import analyze_sender, analyze_urls, email_address_error, extract_features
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
        analyze_result = {
            "verdict": "phishing",
            "alert": {"employee_id": "EMP000", "module": "email_threat",
                      "event_type": "phishing_email", "severity": "high",
                      "risk_score": 90, "details": {"verdict": "phishing"}},
            "urls": [], "explanation": [],
        }
        db = MagicMock()
        with patch("modules.email_threat.api.scan_images", return_value=image_scan), \
             patch("modules.email_threat.api.analyze_email", return_value=analyze_result) as analyze_mock:
            response = analyze(EmailIn(subject="Check screenshot", images=[{"filename": "screenshot.png", "data": "ignored"}]), db)
        self.assertIn("micros0ft-secure.xyz", analyze_mock.call_args.args[2])
        self.assertEqual(response["image_scan"]["embedded_url_count"], 1)
        self.assertTrue(response["image_scan"]["embedded_urls"][0]["reasons"])
        self.assertTrue(response["alert_saved"])
        db.add.assert_called_once()
        db.commit.assert_called_once()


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


class TypoAwareDetectionTests(unittest.TestCase):
    def test_detects_misspelled_promotional_keywords(self):
        features = extract_features(subject="Free przie congratulaationsx", body="")["features"]
        self.assertGreaterEqual(features["spam_hits"], 1)
        self.assertGreaterEqual(features["spam_typo_hits"], 2)

    def test_typo_signal_contributes_to_threat_score(self):
        with patch("modules.email_threat.service.predict_proba", return_value=[0.99, 0.01, 0.0]):
            result = analyze_email(subject="Free przie", body="Claim this offer")
        self.assertEqual(result["verdict"], "suspicious")
        self.assertGreaterEqual(result["threat_risk_percent"], 55)
        self.assertTrue(any("misspelled promotional" in reason for reason in result["explanation"]))


if __name__ == "__main__":
    unittest.main()
