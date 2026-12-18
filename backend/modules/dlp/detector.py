from datetime import datetime, timezone
from modules.dlp.classifier import classify_file, get_classification_level, get_file_domain

# ── Thresholds ────────────────────────────────────────────────────────────────
BULK_DOWNLOAD_THRESHOLD  = 50     # single session
DAILY_DOWNLOAD_THRESHOLD = 100    # cumulative per day
EXTERNAL_DESTINATIONS    = ["usb", "external", "personal_email", "dropbox", "gdrive"]
IMPOSSIBLE_TRAVEL_HOURS  = 2      # hours within which travel between cities is impossible


# ── Permission check (clearance level) ───────────────────────────────────────
def check_clearance(employee_id: str, classification: str, db) -> bool:
    """Hard check: employee's dlp_permission level vs file classification level."""
    from models import Employee
    emp = db.query(Employee).filter(Employee.employee_id == employee_id).first()
    allowed = emp.dlp_permission if emp else "public"
    return get_classification_level(allowed) >= get_classification_level(classification)


# ── Domain check ──────────────────────────────────────────────────────────────
def check_domain_access(employee_id: str, file_domain: str, access_time: datetime, db) -> dict:
    """
    Checks if employee is authorized for this file's domain.
    Returns: { allowed: bool, domain_added_after_access: bool }
    """
    from models import EmployeeDomain
    if file_domain == "general":
        return {"allowed": True, "domain_added_after_access": False}

    domain_record = db.query(EmployeeDomain).filter(
        EmployeeDomain.employee_id == employee_id,
        EmployeeDomain.domain == file_domain
    ).first()

    if not domain_record:
        return {"allowed": False, "domain_added_after_access": False}

    # Check if domain was added AFTER the access (cover-up detection)
    # Only flag if domain was assigned within the last 10 minutes AND after access
    # AND the domain was not seeded (assigned_at is more than 1 day old = seeded)
    assigned_at = domain_record.assigned_at
    if assigned_at is None:
        return {"allowed": True, "domain_added_after_access": False}
    if assigned_at.tzinfo is None:
        assigned_at = assigned_at.replace(tzinfo=timezone.utc)
    if access_time.tzinfo is None:
        access_time = access_time.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)
    # Only flag coverup if domain was assigned AFTER the access AND within 10 mins of now
    recently_assigned = (now - assigned_at).total_seconds() < 600
    added_after = assigned_at > access_time and recently_assigned
    return {"allowed": True, "domain_added_after_access": added_after}


# ── Volume checks ─────────────────────────────────────────────────────────────
def get_daily_download_count(employee_id: str, db) -> int:
    from models import FileEvent
    from sqlalchemy import func, cast, Date
    today = datetime.now(timezone.utc).date()
    result = db.query(func.sum(FileEvent.file_count)).filter(
        FileEvent.employee_id == employee_id,
        FileEvent.action == "download",
        cast(FileEvent.timestamp, Date) == today
    ).scalar()
    return result or 0


# ── Baseline checks ───────────────────────────────────────────────────────────
def get_baseline(employee_id: str, db):
    from models import EmployeeBehaviourBaseline
    return db.query(EmployeeBehaviourBaseline).filter(
        EmployeeBehaviourBaseline.employee_id == employee_id
    ).first()

def is_after_hours(employee_id: str, db, check_time: datetime = None) -> bool:
    baseline = get_baseline(employee_id, db)
    hour = (check_time or datetime.now(timezone.utc)).hour
    if baseline:
        return hour < baseline.usual_login_hour_start or hour >= baseline.usual_login_hour_end
    return hour < 8 or hour >= 20

def is_above_normal_volume(employee_id: str, file_count: int, db) -> bool:
    baseline = get_baseline(employee_id, db)
    if not baseline or baseline.avg_daily_downloads == 0:
        return False
    daily_total = get_daily_download_count(employee_id, db) + file_count
    return daily_total > (baseline.avg_daily_downloads * 2.5)


def get_ml_anomaly_score(employee_id: str, file_count: int,
                         action: str, file_domain: str, db) -> tuple:
    """Returns (ml_score, feature_zscores). Score 0-100, -1 if no model."""
    from modules.dlp.ml_baseline import get_anomaly_score, get_today_features, get_feature_explanation
    features = get_today_features(employee_id, file_count, action, file_domain, db)
    score    = get_anomaly_score(employee_id, features)
    zscores  = get_feature_explanation(employee_id, features)
    return score, zscores


# ── Location checks ───────────────────────────────────────────────────────────
def check_location(employee_id: str, city: str, db, check_time: datetime = None) -> dict:
    """
    Returns:
      impossible_travel: True if same account accessed from different city within 2 hrs
      new_location: True if city not in employee's usual cities baseline
    """
    if not city:
        return {"impossible_travel": False, "new_location": False, "previous_city": None}

    from models import LoginEvent, EmployeeBehaviourBaseline
    from sqlalchemy import desc

    # Get last login
    last_login = db.query(LoginEvent).filter(
        LoginEvent.employee_id == employee_id,
        LoginEvent.success == True
    ).order_by(desc(LoginEvent.timestamp)).first()

    impossible_travel = False
    previous_city = None

    if last_login and last_login.city and last_login.city.lower() != city.lower():
        previous_city = last_login.city
        last_time = last_login.timestamp
        if last_time.tzinfo is None:
            last_time = last_time.replace(tzinfo=timezone.utc)
        reference_time = check_time or datetime.now(timezone.utc)
        hours_diff = (reference_time - last_time).total_seconds() / 3600
        if hours_diff <= IMPOSSIBLE_TRAVEL_HOURS:
            impossible_travel = True

    # Check if city is in usual cities
    baseline = get_baseline(employee_id, db)
    usual_cities = [c.lower() for c in (baseline.usual_cities or [])] if baseline else []
    new_location = city.lower() not in usual_cities if usual_cities else False

    return {
        "impossible_travel": impossible_travel,
        "new_location": new_location,
        "previous_city": previous_city
    }


# ── Main analysis function ────────────────────────────────────────────────────
def analyze_file_event(event: dict, db, event_time: datetime = None) -> dict | None:
    """
    Full DLP analysis. Returns alert dict if suspicious, else None.
    event keys: employee_id, file_name, action, destination, file_count, city, ip_address
    event_time: optional override for testing/seeding (defaults to now)
    """
    now           = event_time or datetime.now(timezone.utc)
    emp_id        = event["employee_id"]
    file_name     = event["file_name"]
    action        = event["action"]
    file_count    = event.get("file_count", 1)
    dest          = (event.get("destination") or "").lower()
    city          = event.get("city", "")
    classification = classify_file(file_name)
    file_domain   = get_file_domain(file_name)

    # ── Run all checks ────────────────────────────────────────────────────────
    has_clearance   = check_clearance(emp_id, classification, db)
    domain_check    = check_domain_access(emp_id, file_domain, now, db)
    is_external     = any(d in dest for d in EXTERNAL_DESTINATIONS)
    is_bulk         = file_count >= BULK_DOWNLOAD_THRESHOLD
    after_hours     = is_after_hours(emp_id, db, now)
    above_volume    = is_above_normal_volume(emp_id, file_count, db)
    ml_score, ml_zscores = get_ml_anomaly_score(emp_id, file_count, action, file_domain, db)
    location_check  = check_location(emp_id, city, db, now) if city else {"impossible_travel": False, "new_location": False, "previous_city": None}
    is_sensitive    = get_classification_level(classification) >= 3  # confidential and above

    triggered   = False
    event_type  = "normal_access"
    risk_score  = 0.0
    severity    = "low"
    flags       = []

    # 1. Hard clearance block — highest priority
    if not has_clearance:
        triggered  = True
        event_type = "clearance_violation"
        risk_score += 45
        severity   = "critical"
        flags.append("clearance_violation")

    # 2. Domain violation — even 1 file triggers this
    if not domain_check["allowed"] and is_sensitive:
        triggered  = True
        event_type = event_type if event_type != "normal_access" else "domain_violation"
        risk_score += 35
        severity   = "critical" if severity == "critical" else "high"
        flags.append("domain_violation")

    # 2b. Cover-up detection — domain added AFTER access
    if domain_check["domain_added_after_access"]:
        triggered  = True
        risk_score += 20
        severity   = "critical"
        flags.append("domain_coverup_detected")

    # 3. External transfer
    if is_external and is_sensitive:
        triggered  = True
        event_type = "external_transfer"
        risk_score += 25
        severity   = "critical"
        flags.append("external_transfer")

    # 4. Bulk download
    if is_bulk and is_sensitive:
        triggered  = True
        event_type = event_type if event_type != "normal_access" else "bulk_download"
        risk_score += 30
        severity   = "critical" if severity == "critical" else "high"
        flags.append("bulk_download")

    # 5. ML anomaly — Mahalanobis distance, chi-square CDF scored 0-100
    # Threshold 75 = more extreme than 75% of this employee's normal days
    # Only fires if no bulk_download flag already (that rule is more specific)
    if ml_score >= 75 and is_sensitive and "bulk_download" not in flags:
        triggered  = True
        event_type = event_type if event_type != "normal_access" else "ml_anomaly_detected"
        risk_score += min(ml_score * 0.3, 30)  # max +30 from ML
        severity   = "critical" if severity == "critical" else "high"
        flags.append("ml_anomaly_detected")

    # 6. After hours
    if after_hours and is_sensitive:
        triggered  = True
        event_type = event_type if event_type != "normal_access" else "after_hours_access"
        risk_score += 15
        severity   = "critical" if severity == "critical" else "high"
        flags.append("after_hours_access")

    # 7. Impossible travel — always critical
    if location_check["impossible_travel"]:
        triggered  = True
        event_type = "impossible_travel"
        risk_score += 40
        severity   = "critical"
        flags.append("impossible_travel")

    # 8. New location — medium
    elif location_check["new_location"]:
        triggered  = True
        event_type = event_type if event_type != "normal_access" else "new_location_access"
        risk_score += 10
        severity   = "critical" if severity == "critical" else ("high" if severity == "high" else "medium")
        flags.append("new_location_access")

    if not triggered:
        return None

    risk_score = min(risk_score, 100.0)

    return {
        "employee_id": emp_id,
        "module": "dlp",
        "event_type": event_type,
        "severity": severity,
        "risk_score": risk_score,
        "timestamp": now.isoformat(),
        "status": "open",
        "details": {
            "file_name": file_name,
            "file_domain": file_domain,
            "classification": classification,
            "action": action,
            "file_count": file_count,
            "destination": event.get("destination"),
            "clearance_check": "passed" if has_clearance else "failed",
            "domain_authorized": domain_check["allowed"],
            "domain_coverup": domain_check["domain_added_after_access"],
            "after_hours": after_hours,
            "city": city,
            "impossible_travel": location_check["impossible_travel"],
            "new_location": location_check["new_location"],
            "previous_city": location_check["previous_city"],
            "flags": flags,
            "ml_anomaly_score": ml_score,
            "ml_feature_zscores": ml_zscores,
        }
    }
