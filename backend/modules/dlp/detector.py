from datetime import datetime, timezone
from modules.dlp.classifier import classify_file, get_classification_level

# Thresholds
BULK_DOWNLOAD_THRESHOLD = 50       # files in one event
HIGH_RISK_CLASSIFICATION = 2       # confidential and above
EXTERNAL_DESTINATIONS = ["usb", "external", "personal_email", "dropbox", "gdrive"]

# Simulated employee permissions (in real system → from DB)
EMPLOYEE_PERMISSIONS = {
    "EMP101": "restricted",
    "EMP102": "confidential",
    "EMP103": "internal",
    "EMP104": "internal",   # has no rights to confidential
}

def check_permission(employee_id: str, classification: str) -> bool:
    allowed = EMPLOYEE_PERMISSIONS.get(employee_id, "public")
    return get_classification_level(allowed) >= get_classification_level(classification)

def analyze_file_event(event: dict) -> dict | None:
    """
    Analyze a file event and return an alert dict if suspicious, else None.
    event keys: employee_id, file_name, action, destination, file_count
    """
    classification = classify_file(event["file_name"])
    is_sensitive = get_classification_level(classification) >= HIGH_RISK_CLASSIFICATION
    has_permission = check_permission(event["employee_id"], classification)
    is_bulk = event.get("file_count", 1) >= BULK_DOWNLOAD_THRESHOLD
    dest = (event.get("destination") or "").lower()
    is_external = any(d in dest for d in EXTERNAL_DESTINATIONS)

    triggered = False
    event_type = "normal_access"
    risk_score = 0.0
    severity = "low"

    if is_sensitive and not has_permission:
        triggered = True
        event_type = "unauthorized_access"
        risk_score += 40
        severity = "high"

    if is_bulk and is_sensitive:
        triggered = True
        if event_type == "normal_access":
            event_type = "bulk_download"
        risk_score += 35
        severity = "high"

    if is_external and is_sensitive:
        triggered = True
        event_type = "external_transfer"   # external always takes highest priority
        risk_score += 25
        severity = "critical"

    if not triggered:
        return None

    risk_score = min(risk_score, 100.0)

    return {
        "employee_id": event["employee_id"],
        "module": "dlp",
        "event_type": event_type,
        "severity": severity,
        "risk_score": risk_score,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "open",
        "details": {
            "file_name": event["file_name"],
            "classification": classification,
            "action": event["action"],
            "file_count": event.get("file_count", 1),
            "destination": event.get("destination"),
            "permission_check": "failed" if not has_permission else "passed",
        }
    }
