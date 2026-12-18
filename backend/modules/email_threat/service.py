"""Analysis pipeline: extract -> inspect -> model -> probability + explanation + SentinelX alert."""
import json
import os
import urllib.request
from datetime import datetime

from .features import extract_features, parse_raw_email
from .model import LABELS, predict_proba

MODULE_NAME = "email_threat"


def _threat_type(label, f, urls_bad):
    categories = []
    spoofed = (f["lookalike_domain"] or f["display_name_brand_mismatch"] or
               f.get("trusted_identity_impersonation", 0))
    risky_file = f["risky_attachment"] or f["macro_attachment"] or f["archive_attachment"]
    if f["credential_hits"] and (urls_bad or spoofed):
        categories.append("Credential phishing")
    if risky_file:
        categories.append("Malware delivery risk")
    if spoofed:
        categories.append("Sender impersonation")
    if urls_bad and not f["credential_hits"]:
        categories.append("Suspicious link")
    if f["reply_to_mismatch"]:
        categories.append("Reply-To mismatch")
    if f["urgency_hits"] and (spoofed or urls_bad):
        categories.append("Social engineering / urgency")
    if f["spam_hits"]:
        categories.append("Spam / unsolicited promotion")
    if f.get("unregistered_employee_sender", 0):
        categories.append("Unverified employee sender")
    if not categories and label == "phishing":
        categories.append("Phishing (model classification)")
    if not categories and label == "suspicious":
        categories.append("Suspicious message")
    return categories or ["No known threat indicators"]


def analyze_email(sender="", subject="", body="", attachments=None, reply_to="",
                  raw_email=None, employee_id="EMP000") -> dict:
    if raw_email:
        p = parse_raw_email(raw_email)
        sender, subject, body = p["sender"], p["subject"], p["body"]
        attachments, reply_to = p["attachments"], p["reply_to"]
    ex = extract_features(sender, subject, body, attachments, reply_to, employee_id)
    f = ex["features"]
    probs = predict_proba(dict(sender=sender, subject=subject, body=body, attachments=attachments or []))
    idx = max(range(3), key=lambda i: probs[i])
    model_label = LABELS[idx]
    bad_urls = [u for u in ex["urls"] if u["reasons"]]
    spoofed = bool(f["lookalike_domain"] or f["display_name_brand_mismatch"] or
                   f.get("trusted_identity_impersonation", 0))
    strong_phishing_signal = bool(f["credential_hits"] and (bad_urls or spoofed))
    spam_signal = f["spam_hits"] >= 2 or (f.get("spam_typo_hits", 0) >= 1 and f["spam_hits"] >= 1)
    unverified_employee = bool(f.get("unregistered_employee_sender", 0))
    other_threat_signal = bool(bad_urls or ex["attachments"]["notes"] or spoofed or
                               f["reply_to_mismatch"] or spam_signal or unverified_employee)
    label = ("phishing" if strong_phishing_signal or model_label == "phishing" else
             "suspicious" if other_threat_signal or model_label == "suspicious" else "legitimate")
    risk = round(min(100.0, (probs[1] * 0.5 + probs[2]) * 100))
    if strong_phishing_signal:
        risk = max(risk, 85)
    elif other_threat_signal:
        risk = max(risk, 55)

    reasons = []
    if f["urgency_hits"]:
        reasons.append("Urgent or threatening language")
    if f["credential_hits"]:
        reasons.append("Requests credentials / account verification")
    if f["spam_hits"]:
        reasons.append("Spam-style promotional wording")
    if f.get("spam_typo_hits", 0):
        reasons.append("Possible misspelled promotional keyword detected")
    if f.get("urgency_typo_hits", 0):
        reasons.append("Possible misspelled urgency keyword detected")
    if f.get("credential_typo_hits", 0):
        reasons.append("Possible misspelled credential/account keyword detected")
    if f.get("urgency_typo_hits", 0):
        reasons.append("Possible misspelled urgency keyword detected")
    for u in bad_urls:
        reasons.append(f"Suspicious URL {u['url']}: " + "; ".join(u["reasons"]))
    reasons += ex["sender"]["notes"] + ex["attachments"]["notes"]
    if not reasons and label == "legitimate":
        reasons.append("No known suspicious indicators found in the supplied content")

    impersonation = "Suspected" if spoofed else \
        ("Reply-To mismatch" if f["reply_to_mismatch"] else "Not detected")
    threat_types = _threat_type(label, f, bool(bad_urls))
    threat = ", ".join(threat_types)
    recommendation = ("Quarantine for review" if label == "phishing" else
                      "Flag and warn the recipient" if label == "suspicious" else "Deliver normally")
    severity = "high" if risk >= 70 else "medium" if risk >= 40 else "low"
    directory_check = ex["sender"]["employee_directory"]
    likely_directory_typo = any("likely one- or two-character" in note
                                for note in directory_check["notes"])
    sender_typo_error_percent = (
        round((1 - directory_check["similarity"]) * 100, 1)
        if directory_check["configured"] and
        (directory_check["matched"] is True or likely_directory_typo) else None
    )
    result = {
        "verdict": label, "model_verdict": model_label,
        "rule_override": label != model_label,
        "confidence": round(probs[idx] * 100, 1), "risk_score": risk,
        "threat_risk_percent": risk,
        "sender_typo_error_percent": sender_typo_error_percent,
        "probabilities": {LABELS[i]: round(probs[i] * 100, 1) for i in range(3)},
        "threat": threat, "threat_types": threat_types,
        "suspicious_url": "Detected" if bad_urls else "Not detected",
        "sender_impersonation": impersonation,
        "suspicious_attachment": "Detected" if ex["attachments"]["notes"] else "Not detected",
        "recommendation": recommendation, "explanation": reasons or ["No suspicious indicators found"],
        "urls": ex["urls"], "sender_info": ex["sender"],
        "employee_directory_check": {
            "configured": directory_check["configured"],
            "matched": directory_check["matched"],
            "employee_id_match": directory_check["employee_id_match"],
        },
    }
    result["alert"] = {
        "employee_id": employee_id, "module": MODULE_NAME,
        "event_type": {"phishing": "phishing_email", "suspicious": "suspicious_email"}.get(label, "legitimate_email"),
        "severity": severity, "risk_score": risk,
        "timestamp": datetime.now().isoformat(timespec="seconds"), "status": "open",
        "details": {"sender": sender, "subject": subject, "threat": threat,
                    "verdict": label, "confidence": result["confidence"],
                    "threat_risk_percent": risk, "reasons": reasons[:8]},
    }
    return result


def push_alert(alert: dict) -> bool:
    """Send an alert to Member 1's backend if SENTINELX_ALERT_URL is set (e.g. http://localhost:8000/api/alerts)."""
    url = os.getenv("SENTINELX_ALERT_URL")
    if not url or alert["details"].get("verdict") == "legitimate":
        return False
    try:
        req = urllib.request.Request(url, json.dumps(alert).encode(), {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=3)
        return True
    except Exception as exc:
        print(f"[email_threat] alert push failed: {exc}")
        return False
