"""Bridge to the existing DLP engine. Never modifies DLP code."""
from __future__ import annotations
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def scan_file(file_name: str, file_size: int, mime_type: str,
              employee_id: str, destination: str = "internal") -> dict:
    """
    Call the existing DLP analyze_file_event() and return a normalised result dict.
    Returns: {"status": "clean"|"alert", "event_type": str, "severity": str,
              "risk_score": float, "details": dict}
    """
    try:
        from modules.dlp.detector import analyze_file_event
        event = {
            "employee_id": employee_id,
            "file_name":   file_name,
            "action":      "transfer",
            "destination": destination,
            "file_count":  1,
        }
        result = analyze_file_event(event)
        if result is None:
            return {"status": "clean", "event_type": "normal_transfer",
                    "severity": "low", "risk_score": 0.0, "details": {}}
        return {
            "status":     "alert",
            "event_type": result.get("event_type", "unknown"),
            "severity":   result.get("severity", "low"),
            "risk_score": result.get("risk_score", 0.0),
            "details":    result.get("details", {}),
        }
    except Exception as exc:
        logger.warning("DLP bridge error (non-fatal): %s", exc)
        return {"status": "unavailable", "event_type": "scan_error",
                "severity": "low", "risk_score": 0.0, "details": {"error": str(exc)}}


def should_reject(dlp_result: dict) -> bool:
    """Return True if DLP result means the transfer must be blocked."""
    return dlp_result.get("status") == "alert" and \
           dlp_result.get("severity") in ("critical", "high")


def requires_approval(dlp_result: dict) -> bool:
    """Return True if DLP result requires manager approval before transfer."""
    return dlp_result.get("status") == "alert" and \
           dlp_result.get("severity") == "medium"
