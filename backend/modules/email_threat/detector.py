"""Adapter from the email analyzer to SentinelX shared alert conventions."""
from datetime import datetime, timezone
from typing import Dict, Optional

from .service import analyze_email

MODULE = "email_threat"


def _event_type(result: Dict) -> str:
    """Choose the most specific shared event category from detected signals."""
    verdict = result.get("verdict")
    details = result.get("alert", {}).get("details", {})
    reasons = " ".join(str(reason).lower() for reason in result.get("explanation", []))
    threat_types = {str(item).lower() for item in result.get("threat_types", [])}
    if any("attachment" in reason or "macro-enabled" in reason or "executable" in reason
           for reason in reasons.split(".")) or "malware delivery risk" in threat_types:
        return "malicious_attachment"
    if "sender impersonation" in threat_types or result.get("sender_impersonation") == "Suspected":
        return "sender_impersonation"
    if result.get("suspicious_url") == "Detected" or "suspicious link" in threat_types:
        return "suspicious_url"
    if "spam / unsolicited promotion" in threat_types:
        return "spam"
    if verdict == "phishing":
        return "phishing_detected"
    # Keep low-confidence model-only cases advisory and schema-compatible.
    return "spam" if verdict == "suspicious" else "phishing_detected"


def analyze_message(sender: str = "", subject: str = "", body: str = "",
                    attachments: Optional[list] = None, reply_to: str = "",
                    employee_id: str = "unknown") -> Dict:
    """Run the existing detector and normalize its alert for the shared backend."""
    result = analyze_email(sender=sender, subject=subject, body=body,
                           attachments=attachments or [], reply_to=reply_to,
                           employee_id=employee_id or "unknown")
    return normalize_analysis_result(result, employee_id=employee_id)


def normalize_analysis_result(result: Dict, employee_id: str = "unknown") -> Dict:
    """Adapt an already-computed analyzer result without running inference again."""
    verdict = result.get("verdict", "suspicious")
    risk_score = float(result.get("risk_score", 0))
    severity = ("critical" if risk_score >= 90 else "high" if risk_score >= 70
                else "medium" if risk_score >= 40 else "low")
    source_alert = result.get("alert", {})
    normalized_alert = {
        "employee_id": employee_id or "unknown",
        "module": MODULE,
        "event_type": _event_type(result),
        "severity": severity,
        "risk_score": risk_score,
        "timestamp": datetime.now(timezone.utc),
        "status": "open",
        "details": {
            **source_alert.get("details", {}),
            "verdict": verdict,
            "threat_types": result.get("threat_types", []),
            "explanation": result.get("explanation", [])[:12],
            "model_verdict": result.get("model_verdict"),
            "confidence": result.get("confidence"),
        },
    }
    return {"verdict": verdict, "risk_score": risk_score,
            "threat_types": result.get("threat_types", []),
            "explanation": result.get("explanation", []),
            "alert": normalized_alert if verdict != "legitimate" else None,
            "clean": verdict == "legitimate"}
