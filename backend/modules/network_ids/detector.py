from datetime import datetime, timezone
from .ip_analyzer import is_known_ip, get_unfamiliar_ips
from .risk_scoring import calculate_risk_score, severity_from_score

FAILED_LOGIN_THRESHOLD = 3
WORK_HOUR_START = 7   # 07:00
WORK_HOUR_END = 20    # 20:00


def _detect_flags(employee_id: str, events: list[dict]) -> tuple[list[str], dict]:
    flags: list[str] = []
    details: dict = {}

    failed = [e for e in events if e["status"] == "failed"]
    details["failed_attempts"] = len(failed)
    if len(failed) >= FAILED_LOGIN_THRESHOLD:
        flags.append("repeated_failed_logins")

    unfamiliar = get_unfamiliar_ips(employee_id, events)
    if unfamiliar:
        flags.append("unfamiliar_ip")
        details["unfamiliar_ips"] = list(set(unfamiliar))

    # success after failures in chronological order
    had_failure = False
    for e in sorted(events, key=lambda x: x["timestamp"]):
        if e["status"] == "failed":
            had_failure = True
        elif e["status"] == "success" and had_failure:
            flags.append("success_after_failures")
            details["login_result"] = "success_after_failures"
            details["source_ip"] = e["ip_address"]
            details["ip_status"] = "unfamiliar" if not is_known_ip(employee_id, e["ip_address"]) else "known"
            break

    # off-hours login
    off_hours = [
        e for e in events
        if not (WORK_HOUR_START <= e["timestamp"].hour < WORK_HOUR_END)
    ]
    if off_hours:
        flags.append("off_hours_login")
        details["off_hours_timestamps"] = [e["timestamp"].isoformat() for e in off_hours]

    # location anomaly
    locations = list({e["location"] for e in events if e.get("location")})
    details["locations"] = locations
    if len(locations) > 1:
        flags.append("multiple_locations")
        details["location_anomaly"] = True

    return flags, details


def analyze_employee(employee_id: str, events: list[dict]) -> dict | None:
    flags, details = _detect_flags(employee_id, events)
    if not flags:
        return None

    score = calculate_risk_score(flags)
    return {
        "employee_id": employee_id,
        "module": "network_ids",
        "event_type": flags[0],
        "severity": severity_from_score(score),
        "risk_score": score,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "open",
        "details": details,
    }


def run_detection(grouped_events: dict[str, list[dict]]) -> list[dict]:
    return [
        alert
        for emp_id, events in grouped_events.items()
        if (alert := analyze_employee(emp_id, events)) is not None
    ]
