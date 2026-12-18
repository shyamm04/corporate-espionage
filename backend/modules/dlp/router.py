from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from database import get_db
from schemas import FileEventIn
from models import FileEvent, SecurityAlert, EmployeeDomain, EmployeeBehaviourBaseline, Employee, LoginEvent
from modules.dlp.detector import analyze_file_event
from modules.dlp.classifier import classify_file, get_file_domain
from modules.dlp.watermark import embed as wm_embed, decode as wm_decode
from datetime import datetime, timezone
from pydantic import BaseModel
from typing import Optional
import bcrypt

router = APIRouter(prefix="/dlp", tags=["DLP"])

# ── File catalogue — all files employees can see/attempt ─────────────────────
FILE_CATALOGUE = [
    # sales
    {"file_name": "Sales_Report_Q4.xlsx",         "domain": "sales",      "classification": "internal",    "description": "Q4 sales performance report"},
    {"file_name": "Sales_Pipeline_Active.xlsx",    "domain": "sales",      "classification": "internal",    "description": "Active deals and pipeline stages"},
    {"file_name": "Sales_Forecast_2026.xlsx",      "domain": "sales",      "classification": "confidential", "description": "Annual sales forecast and targets"},
    {"file_name": "Client_Contracts_2025.pdf",     "domain": "sales",      "classification": "confidential", "description": "Signed client contracts"},
    {"file_name": "Sales_Strategy_Memo.pdf",       "domain": "sales",      "classification": "restricted",   "description": "Sales strategy — management only"},
    # finance
    {"file_name": "Finance_Budget_2026.xlsx",      "domain": "finance",    "classification": "internal",    "description": "Annual budget allocation"},
    {"file_name": "Quarterly_P&L_Q3.xlsx",         "domain": "finance",    "classification": "internal",    "description": "Q3 profit and loss statement"},
    {"file_name": "Audit_Report_2025.pdf",         "domain": "finance",    "classification": "confidential", "description": "Internal audit findings"},
    {"file_name": "Tax_Filings_2025.xlsx",         "domain": "finance",    "classification": "confidential", "description": "Corporate tax filing documents"},
    {"file_name": "Finance_Strategy_2026.pdf",     "domain": "finance",    "classification": "restricted",   "description": "Finance strategy — management only"},
    # hr
    {"file_name": "HR_Records_2025.xlsx",          "domain": "hr",         "classification": "internal",    "description": "Employee records and profiles"},
    {"file_name": "Recruitment_Pipeline_Q4.xlsx",  "domain": "hr",         "classification": "internal",    "description": "Open positions and candidate pipeline"},
    {"file_name": "Payroll_Nov_2025.xlsx",         "domain": "hr",         "classification": "confidential", "description": "Monthly payroll — confidential"},
    {"file_name": "Performance_Reviews_2025.xlsx", "domain": "hr",         "classification": "confidential", "description": "Annual performance review scores"},
    {"file_name": "HR_Strategy_2026.pdf",          "domain": "hr",         "classification": "restricted",   "description": "HR strategy — management only"},
    # management (CEO only)
    {"file_name": "Corporate_Strategy_2026.pdf",   "domain": "management", "classification": "restricted",   "description": "5-year corporate strategy"},
    {"file_name": "Board_Meeting_Notes_Q4.pdf",    "domain": "management", "classification": "restricted",   "description": "Board meeting minutes"},
    {"file_name": "Acquisition_Targets_2026.pdf",  "domain": "management", "classification": "restricted",   "description": "M&A targets — CEO eyes only"},
    # it
    {"file_name": "Network_Infrastructure.pdf",   "domain": "it",         "classification": "confidential", "description": "Network topology and server map"},
    {"file_name": "Software_Licenses_2025.xlsx",  "domain": "it",         "classification": "internal",    "description": "Software license inventory"},
]

FILE_CONTENT = {
    "sales": """NEXACORP INDIA — SALES REPORT (INTERNAL)
═══════════════════════════════════════════
Q4 Sales Performance Summary
──────────────────────────────
Tata Consultancy Services     ₹42,00,000   Stage: Closed Won
Infosys Ltd                   ₹38,50,000   Stage: Negotiation
Wipro Technologies            ₹29,00,000   Stage: Proposal
HCL Technologies              ₹21,50,000   Stage: Closed Won
Tech Mahindra                 ₹17,80,000   Stage: Discovery

Total Pipeline Value: ₹1,48,80,000
Closed Won YTD:       ₹89,20,000
Forecast Q4:          ₹1,10,00,000

Top Rep: Karthik Reddy — ₹31,20,000 closed
At-Risk Deals: Wipro (competitor pricing pressure)

INTERNAL — Sales team only.""",

    "hr": """NEXACORP INDIA — HR RECORDS (CONFIDENTIAL)
═══════════════════════════════════════════
Employee Records — November 2025
──────────────────────────────────
EMP001  Arjun Mehta      CEO                  ₹45,00,000/yr
EMP002  Priya Nair       Sales Manager        ₹18,00,000/yr
EMP003  Rajan Iyer       Finance Manager      ₹17,50,000/yr
EMP004  Sunita Sharma    HR Manager           ₹16,00,000/yr
EMP101  Karthik Reddy    Sales Executive      ₹8,40,000/yr
EMP102  Divya Krishnan   Sales Executive      ₹7,80,000/yr
EMP103  Vikram Patel     Finance Executive    ₹8,00,000/yr
EMP104  Meera Joshi      Finance Executive    ₹7,60,000/yr
EMP105  Anil Kumar       HR Executive         ₹7,20,000/yr
EMP106  Pooja Desai      HR Executive         ₹7,00,000/yr

Open Positions: 2 Sales, 1 Finance
Pending Appraisals: EMP101, EMP103, EMP105

CONFIDENTIAL — HR Manager and above only.""",

    "finance": """NEXACORP INDIA — FINANCE REPORT (INTERNAL)
═══════════════════════════════════════════
Q3 Financial Summary
──────────────────────
Revenue:          ₹4,20,00,000
Operating Costs:  ₹3,10,00,000
Gross Profit:     ₹1,10,00,000
EBITDA:           ₹89,00,000

Budget vs Actual:
  Sales:       ₹1.2Cr budget  /  ₹1.1Cr actual  (-8%)
  Operations:  ₹80L budget    /  ₹82L actual    (+2.5%)
  HR:          ₹40L budget    /  ₹39L actual    (-2.5%)

GST Filing: On track for December deadline
Audit Status: Clean — no material findings

INTERNAL — Finance team only.""",

    "management": """NEXACORP INDIA — CORPORATE STRATEGY (RESTRICTED)
═══════════════════════════════════════════════════
2026 Corporate Strategy
─────────────────────────
Objective 1: Expand to Hyderabad, Pune, Chennai offices
Objective 2: Launch SaaS product line by Q2 2026
Objective 3: Headcount growth +20% in Engineering
Objective 4: IPO readiness assessment by Q3 2026

Board Priorities:
  - Acquisition target: Bengaluru-based AI startup
  - Cybersecurity investment: ₹2Cr approved
  - ESG compliance framework by Q1 2026

RESTRICTED — CEO and Board only.""",

    "purchases": """NEXACORP INDIA — PROCUREMENT REPORT (INTERNAL)
═══════════════════════════════════════════════
November Purchase Orders
──────────────────────────
PO-2025-1142  Lenovo India Pvt Ltd       ₹4,52,000   Approved
PO-2025-1143  Microsoft India            ₹1,28,000   Pending
PO-2025-1144  HP India (Toner/Ink)       ₹84,000     Approved
PO-2025-1145  Amazon Business India      ₹32,000     Approved
PO-2025-1146  Zoho Corporation           ₹11,000     Pending

Total Committed: ₹7,07,000
Budget Remaining: ₹12,93,000
Next Review: Dec 15

INTERNAL — Procurement team only.""",

    "it": """NEXACORP INDIA — IT INFRASTRUCTURE (CONFIDENTIAL)
═══════════════════════════════════════════════════
Network Topology Summary
──────────────────────────
Bengaluru HQ:  10.0.0.0/24   62 endpoints   Fortinet NGFW
Hyderabad:     10.1.0.0/24   28 endpoints   Cisco ASA
Remote VPN:    10.99.0.0/24  Variable       WireGuard

Servers:
  AD-01  10.0.0.10   Active Directory (Primary)
  FS-01  10.0.0.11   File Server
  DB-01  10.0.0.12   PostgreSQL (SentinelX)
  APP-01 10.0.0.13   Application Server

Open Tickets: 4 (3 low, 1 medium)
Last Patch Cycle: Nov 25 — all systems current

CONFIDENTIAL — IT dept only.""",
}


# ── Session schemas ───────────────────────────────────────────────────────────
class LoginIn(BaseModel):
    employee_id: str
    password: str

class LogoutIn(BaseModel):
    login_event_id: int

class DownloadIn(BaseModel):
    employee_id: str
    file_name: str
    login_event_id: int
    city: Optional[str] = "Bengaluru"
    ip_address: Optional[str] = "192.168.1.1"


# ── POST /dlp/session/login ───────────────────────────────────────────────────
@router.post("/session/login")
def session_login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    emp = db.query(Employee).filter(Employee.employee_id == body.employee_id).first()
    ip = request.client.host if request.client else "127.0.0.1"

    # Wrong employee ID or no password set
    if not emp or not emp.password_hash:
        db.add(LoginEvent(employee_id=body.employee_id, ip_address=ip,
                          city="Unknown", success=False,
                          logout_time=None, session_duration_minutes=None))
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    pw_ok = bcrypt.checkpw(body.password.encode(), emp.password_hash.encode())
    if not pw_ok:
        db.add(LoginEvent(employee_id=body.employee_id, ip_address=ip,
                          city="Bengaluru", latitude=12.9716, longitude=77.5946,
                          success=False, logout_time=None, session_duration_minutes=None))
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    login_ev = LoginEvent(employee_id=emp.employee_id, ip_address=ip,
                          city="Bengaluru", latitude=12.9716, longitude=77.5946,
                          success=True, logout_time=None, session_duration_minutes=None)
    db.add(login_ev)
    db.commit()
    db.refresh(login_ev)

    # Authorized domains
    auth_domains = [d.domain for d in db.query(EmployeeDomain)
                    .filter(EmployeeDomain.employee_id == emp.employee_id).all()]

    # Files this employee can see (their domains) + restricted files for demo
    from modules.dlp.classifier import get_classification_level
    emp_level = get_classification_level(emp.dlp_permission)
    authorized_files, restricted_files = [], []
    for f in FILE_CATALOGUE:
        if f["domain"] in auth_domains:
            f_copy = dict(f)
            f_copy["can_download"] = emp_level >= get_classification_level(f["classification"])
            authorized_files.append(f_copy)
        else:
            restricted_files.append(dict(f))

    return {
        "login_event_id": login_ev.id,
        "employee_id": emp.employee_id,
        "name": emp.name,
        "department": emp.department,
        "role": emp.role,
        "dlp_permission": emp.dlp_permission,
        "manager_id": getattr(emp, 'manager_id', None),
        "authorized_domains": auth_domains,
        "authorized_files": authorized_files,
        "restricted_files": restricted_files[:4],
    }


# ── POST /dlp/session/logout ──────────────────────────────────────────────────
@router.post("/session/logout")
def session_logout(body: LogoutIn, db: Session = Depends(get_db)):
    ev = db.query(LoginEvent).filter(LoginEvent.id == body.login_event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Login event not found")
    now = datetime.now(timezone.utc)
    login_ts = ev.timestamp
    if login_ts.tzinfo is None:
        login_ts = login_ts.replace(tzinfo=timezone.utc)
    duration = (now - login_ts).total_seconds() / 60
    ev.logout_time = now
    ev.session_duration_minutes = round(duration, 1)
    db.commit()
    return {"message": "Logged out", "session_duration_minutes": round(duration, 1)}


# ── POST /dlp/session/download ────────────────────────────────────────────────
@router.post("/session/download")
def session_download(body: DownloadIn, db: Session = Depends(get_db)):
    emp = db.query(Employee).filter(Employee.employee_id == body.employee_id).first()
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")

    # Block download if employee risk is frozen (pending manager review)
    if emp.risk_frozen:
        raise HTTPException(status_code=403, detail="Your account is under security review. Contact your manager.")

    # Get city from the login event
    login_ev = db.query(LoginEvent).filter(LoginEvent.id == body.login_event_id).first()
    city = login_ev.city if login_ev else body.city
    ip   = login_ev.ip_address if login_ev else body.ip_address

    # Write file event
    file_domain = get_file_domain(body.file_name)
    db.add(FileEvent(
        employee_id=body.employee_id, file_name=body.file_name,
        file_classification=classify_file(body.file_name),
        file_domain=file_domain, action="download",
        destination=None, file_count=1, ip_address=ip, city=city,
    ))
    db.commit()

    # Run full DLP + ML analysis
    event_dict = {"employee_id": body.employee_id, "file_name": body.file_name,
                  "action": "download", "destination": None, "file_count": 1,
                  "city": city, "ip_address": ip}
    alert_data = analyze_file_event(event_dict, db)

    alert_out = None
    if alert_data:
        from models import RiskAuditLog
        db_alert = SecurityAlert(
            employee_id=alert_data["employee_id"], module=alert_data["module"],
            event_type=alert_data["event_type"], severity=alert_data["severity"],
            risk_score=alert_data["risk_score"], status=alert_data["status"],
            details=alert_data["details"],
        )
        db.add(db_alert)
        db.commit()
        db.refresh(db_alert)

        # Update rolling risk score on employee
        old_score = emp.current_risk_score or 0.0
        new_score = min(old_score + alert_data["risk_score"] * 0.3, 100.0)
        db.add(RiskAuditLog(
            employee_id=emp.employee_id, old_score=old_score, new_score=new_score,
            reason="alert_triggered", changed_by="system", alert_id=db_alert.id
        ))
        emp.current_risk_score = new_score
        if new_score >= 60.0:
            emp.risk_frozen = True
        db.commit()

        alert_out = {
            "event_type": alert_data["event_type"],
            "severity": alert_data["severity"],
            "risk_score": alert_data["risk_score"],
            "flags": alert_data["details"].get("flags", []),
        }

    # Clearance check — deny file content if blocked
    from modules.dlp.classifier import get_classification_level
    emp_level  = get_classification_level(emp.dlp_permission)
    file_level = get_classification_level(classify_file(body.file_name))
    allowed    = emp_level >= file_level

    # Also deny if domain violation
    auth_domains = [d.domain for d in db.query(EmployeeDomain)
                    .filter(EmployeeDomain.employee_id == body.employee_id).all()]
    if file_domain not in auth_domains and file_domain != "general":
        allowed = False

    content = FILE_CONTENT.get(file_domain, FILE_CONTENT["sales"]) if allowed else None

    # Embed invisible canary watermark so leaks can be traced back to this employee
    if content:
        content = wm_embed(content, body.employee_id, file_domain)

    return {"allowed": allowed, "file_content": content, "alert": alert_out}


# ── GET /dlp/session/activity ─────────────────────────────────────────────────
@router.get("/session/activity")
def session_activity(employee_id: str, db: Session = Depends(get_db)):
    """Today's download count + last 5 alerts for the employee dashboard."""
    from sqlalchemy import cast, Date
    today = datetime.now(timezone.utc).date()
    today_downloads = db.query(FileEvent).filter(
        FileEvent.employee_id == employee_id,
        FileEvent.action == "download",
        cast(FileEvent.timestamp, Date) == today,
    ).count()
    alerts = db.query(SecurityAlert).filter(
        SecurityAlert.module == "dlp",
        SecurityAlert.employee_id == employee_id,
    ).order_by(SecurityAlert.timestamp.desc()).limit(5).all()
    return {
        "today_downloads": today_downloads,
        "recent_alerts": [_fmt_alert(a) for a in alerts],
    }


# ── Analyze a file event ──────────────────────────────────────────────────────
@router.post("/analyze", response_model=dict)
def analyze_event(event: FileEventIn, db: Session = Depends(get_db)):
    db_event = FileEvent(
        employee_id=event.employee_id,
        file_name=event.file_name,
        file_classification=classify_file(event.file_name),
        file_domain=get_file_domain(event.file_name),
        action=event.action,
        destination=event.destination,
        file_count=event.file_count,
        ip_address=event.ip_address,
        city=event.city,
    )
    db.add(db_event)
    db.commit()

    alert_data = analyze_file_event(event.model_dump(), db)

    if alert_data is None:
        return {"status": "clean", "message": "No threat detected"}

    db_alert = SecurityAlert(
        employee_id=alert_data["employee_id"],
        module=alert_data["module"],
        event_type=alert_data["event_type"],
        severity=alert_data["severity"],
        risk_score=alert_data["risk_score"],
        status=alert_data["status"],
        details=alert_data["details"],
    )
    db.add(db_alert)
    db.commit()
    db.refresh(db_alert)

    return {"status": "alert", "alert": alert_data}


# ── Get all DLP alerts ────────────────────────────────────────────────────────
@router.get("/alerts")
def get_dlp_alerts(db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).filter(SecurityAlert.module == "dlp").all()
    return [_fmt_alert(a) for a in alerts]


# ── Get alerts by employee ────────────────────────────────────────────────────
@router.get("/alerts/{employee_id}")
def get_alerts_by_employee(employee_id: str, db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).filter(
        SecurityAlert.module == "dlp",
        SecurityAlert.employee_id == employee_id
    ).all()
    return [_fmt_alert(a) for a in alerts]


# ── Get all file events ───────────────────────────────────────────────────────
@router.get("/file-events")
def get_file_events(db: Session = Depends(get_db)):
    events = db.query(FileEvent).all()
    return [
        {
            "id": e.id, "employee_id": e.employee_id, "file_name": e.file_name,
            "file_classification": e.file_classification, "file_domain": e.file_domain,
            "action": e.action, "destination": e.destination, "file_count": e.file_count,
            "city": e.city, "ip_address": e.ip_address,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        }
        for e in events
    ]


# ── Summary stats for dashboard ───────────────────────────────────────────────
@router.get("/summary")
def get_dlp_summary(db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).filter(SecurityAlert.module == "dlp").all()
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in alerts:
        if a.severity:
            by_severity[a.severity.value] = by_severity.get(a.severity.value, 0) + 1
    return {
        "total_alerts": len(alerts),
        "by_severity": by_severity,
        "open": sum(1 for a in alerts if a.status and a.status.value == "open"),
        "under_investigation": sum(1 for a in alerts if a.status and a.status.value == "under_investigation"),
        "resolved": sum(1 for a in alerts if a.status and a.status.value == "resolved"),
    }


# ── Explainable AI ────────────────────────────────────────────────────────────
@router.get("/explain/{alert_id}")
def explain_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == alert_id, SecurityAlert.module == "dlp"
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    d = alert.details or {}
    reasons = []
    recommendations = []
    flags = d.get("flags", [])

    if "clearance_violation" in flags:
        reasons.append(f"{alert.employee_id} tried to access '{d.get('file_name')}' classified as '{d.get('classification')}' but their clearance level does not permit this.")
        recommendations.append("Block access immediately and revoke session.")

    if "domain_violation" in flags:
        reasons.append(f"File belongs to domain '{d.get('file_domain')}' which is NOT in {alert.employee_id}'s authorized domains.")
        recommendations.append("Verify with manager if cross-domain access was authorized. If not, escalate.")

    if "domain_coverup_detected" in flags:
        reasons.append(f"The domain was added to {alert.employee_id}'s profile AFTER the file was accessed — possible cover-up attempt.")
        recommendations.append("Audit who added the domain and when. Treat as critical incident.")

    if "external_transfer" in flags:
        reasons.append(f"File was sent to external destination: '{d.get('destination')}'. Confidential data must not leave the network.")
        recommendations.append("Block the transfer, quarantine the file, escalate to security team.")

    if "bulk_download" in flags:
        reasons.append(f"{alert.employee_id} downloaded {d.get('file_count')} files in one session. Normal threshold is 50.")
        recommendations.append("Suspend download privileges and request manager approval.")

    if "slow_exfiltration" in flags:
        reasons.append(f"Cumulative daily downloads exceeded 2.5x the employee's normal baseline — pattern consistent with slow data exfiltration.")
        recommendations.append("Review last 7 days of file activity for this employee.")

    if "after_hours_access" in flags:
        reasons.append(f"Access occurred outside this employee's normal working hours.")
        recommendations.append("Verify if employee was on duty. If not, investigate.")

    if "impossible_travel" in flags:
        reasons.append(f"Account accessed from '{d.get('city')}' but was previously active in '{d.get('previous_city')}' within {2} hours — physically impossible.")
        recommendations.append("Assume account is compromised. Force logout, reset credentials immediately.")

    if "new_location_access" in flags:
        reasons.append(f"Login from '{d.get('city')}' which is not in this employee's usual locations.")
        recommendations.append("Send verification to employee. If unrecognized, treat as account takeover.")

    return {
        "alert_id": alert_id,
        "employee_id": alert.employee_id,
        "severity": alert.severity.value if alert.severity else None,
        "risk_score": alert.risk_score,
        "flags": flags,
        "why_flagged": reasons,
        "recommendations": recommendations,
        "file": d.get("file_name"),
        "file_domain": d.get("file_domain"),
        "classification": d.get("classification"),
    }


# ── Employee baseline ─────────────────────────────────────────────────────────
@router.get("/baseline/{employee_id}")
def get_baseline(employee_id: str, db: Session = Depends(get_db)):
    baseline = db.query(EmployeeBehaviourBaseline).filter(
        EmployeeBehaviourBaseline.employee_id == employee_id
    ).first()
    if not baseline:
        raise HTTPException(status_code=404, detail="No baseline found for this employee")
    return {
        "employee_id": baseline.employee_id,
        "avg_daily_downloads": baseline.avg_daily_downloads,
        "avg_daily_accesses": baseline.avg_daily_accesses,
        "usual_login_hour_start": baseline.usual_login_hour_start,
        "usual_login_hour_end": baseline.usual_login_hour_end,
        "usual_cities": baseline.usual_cities,
        "primary_domains": baseline.primary_domains,
        "last_updated": baseline.last_updated.isoformat() if baseline.last_updated else None,
    }


# ── Update alert status ──────────────────────────────────────────────────────
@router.patch("/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, new_status: str, db: Session = Depends(get_db)):
    valid = ["open", "under_investigation", "resolved"]
    if new_status not in valid:
        raise HTTPException(status_code=400, detail=f"Status must be one of {valid}")
    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == alert_id,
        SecurityAlert.module == "dlp"
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    old_status = alert.status.value
    alert.status = new_status
    db.commit()
    return {
        "alert_id": alert_id,
        "previous_status": old_status,
        "new_status": new_status,
        "message": f"Alert {alert_id} updated to '{new_status}'"
    }


# ── GET /dlp/team/{manager_id} — get team members ────────────────────────────
@router.get("/team/{manager_id}")
def get_team(manager_id: str, db: Session = Depends(get_db)):
    mgr = db.query(Employee).filter(Employee.employee_id == manager_id).first()
    if not mgr:
        raise HTTPException(status_code=404, detail="Employee not found")
    # CEO sees all; managers see their direct reports
    if mgr.dlp_permission == "restricted":
        members = db.query(Employee).filter(Employee.employee_id != manager_id).all()
    else:
        members = db.query(Employee).filter(Employee.manager_id == manager_id).all()
    result = []
    for m in members:
        alerts = db.query(SecurityAlert).filter(
            SecurityAlert.employee_id == m.employee_id,
            SecurityAlert.module == "dlp"
        ).order_by(SecurityAlert.timestamp.desc()).limit(3).all()
        from sqlalchemy import cast, Date
        from datetime import date
        today_dl = db.query(FileEvent).filter(
            FileEvent.employee_id == m.employee_id,
            FileEvent.action == "download",
            cast(FileEvent.timestamp, Date) == date.today()
        ).count()
        result.append({
            "employee_id": m.employee_id,
            "name": m.name,
            "role": m.role,
            "department": m.department,
            "dlp_permission": m.dlp_permission,
            "manager_id": m.manager_id,
            "current_risk_score": m.current_risk_score or 0.0,
            "risk_frozen": m.risk_frozen or False,
            "today_downloads": today_dl,
            "recent_alerts": [_fmt_alert(a) for a in alerts],
            "alert_count": db.query(SecurityAlert).filter(
                SecurityAlert.employee_id == m.employee_id,
                SecurityAlert.status == "open"
            ).count(),
        })
    return result


class AddMemberIn(BaseModel):
    employee_id: str
    name: str
    department: str
    role: str
    password: str
    dlp_permission: str = "internal"


# ── POST /dlp/team/add-manager — CEO adds a manager ───────────────────────────
@router.post("/team/add-manager")
def add_manager(body: AddMemberIn, ceo_id: str, db: Session = Depends(get_db)):
    ceo = db.query(Employee).filter(Employee.employee_id == ceo_id).first()
    if not ceo or ceo.dlp_permission != "restricted":
        raise HTTPException(status_code=403, detail="Only CEO can add managers")
    if db.query(Employee).filter(Employee.employee_id == body.employee_id).first():
        raise HTTPException(status_code=400, detail="Employee ID already exists")
    import bcrypt as _bcrypt
    new_emp = Employee(
        employee_id=body.employee_id, name=body.name,
        department=body.department, role=body.role,
        dlp_permission="confidential",
        password_hash=_bcrypt.hashpw(body.password.encode(), _bcrypt.gensalt()).decode(),
        manager_id=ceo_id,
    )
    db.add(new_emp)
    db.commit()
    # Auto-assign domain matching their department
    dept_domain = body.department.lower()
    db.add(EmployeeDomain(employee_id=body.employee_id, domain=dept_domain, assigned_by=ceo_id))
    db.add(EmployeeDomain(employee_id=body.employee_id, domain="management", assigned_by=ceo_id))
    db.commit()
    return {"status": "created", "employee_id": body.employee_id, "role": "manager", "dlp_permission": "confidential"}


# ── POST /dlp/team/add-employee — Manager adds an employee ────────────────────
@router.post("/team/add-employee")
def add_employee(body: AddMemberIn, manager_id: str, db: Session = Depends(get_db)):
    mgr = db.query(Employee).filter(Employee.employee_id == manager_id).first()
    if not mgr or mgr.dlp_permission not in ("confidential", "restricted"):
        raise HTTPException(status_code=403, detail="Only managers can add employees")
    if db.query(Employee).filter(Employee.employee_id == body.employee_id).first():
        raise HTTPException(status_code=400, detail="Employee ID already exists")
    import bcrypt as _bcrypt
    new_emp = Employee(
        employee_id=body.employee_id, name=body.name,
        department=mgr.department, role=body.role,
        dlp_permission="internal",
        password_hash=_bcrypt.hashpw(body.password.encode(), _bcrypt.gensalt()).decode(),
        manager_id=manager_id,
    )
    db.add(new_emp)
    db.commit()
    # Auto-assign same domain as manager's department
    dept_domain = mgr.department.lower()
    db.add(EmployeeDomain(employee_id=body.employee_id, domain=dept_domain, assigned_by=manager_id))
    db.commit()
    return {"status": "created", "employee_id": body.employee_id, "role": "employee", "dlp_permission": "internal", "manager": mgr.name}


@router.post("/assign-domain")
def assign_domain(employee_id: str, domain: str, assigned_by: str, db: Session = Depends(get_db)):
    emp = db.query(Employee).filter(Employee.employee_id == employee_id).first()
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    existing = db.query(EmployeeDomain).filter(
        EmployeeDomain.employee_id == employee_id,
        EmployeeDomain.domain == domain
    ).first()
    if existing:
        return {"status": "already_exists", "message": f"{employee_id} already has domain '{domain}'"}
    db.add(EmployeeDomain(employee_id=employee_id, domain=domain, assigned_by=assigned_by))
    db.commit()
    return {"status": "assigned", "employee_id": employee_id, "domain": domain}


# ── Admin: view employee domains ──────────────────────────────────────────────
@router.get("/domains/{employee_id}")
def get_employee_domains(employee_id: str, db: Session = Depends(get_db)):
    domains = db.query(EmployeeDomain).filter(EmployeeDomain.employee_id == employee_id).all()
    return [
        {
            "domain": d.domain,
            "assigned_by": d.assigned_by,
            "assigned_at": d.assigned_at.isoformat() if d.assigned_at else None,
        }
        for d in domains
    ]


# ── Risk management endpoints ────────────────────────────────────────────────

class RiskActionIn(BaseModel):
    target_employee_id: str
    actor_id: str  # who is doing the action
    reason: Optional[str] = ""


@router.get("/risk/{employee_id}")
def get_risk(employee_id: str, db: Session = Depends(get_db)):
    from models import RiskAuditLog, RiskApproval
    emp = db.query(Employee).filter(Employee.employee_id == employee_id).first()
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    history = db.query(RiskAuditLog).filter(
        RiskAuditLog.employee_id == employee_id
    ).order_by(RiskAuditLog.timestamp.desc()).limit(10).all()
    return {
        "employee_id": employee_id,
        "name": emp.name,
        "current_risk_score": emp.current_risk_score or 0.0,
        "risk_frozen": emp.risk_frozen or False,
        "history": [{
            "id": h.id, "old_score": h.old_score, "new_score": h.new_score,
            "reason": h.reason, "changed_by": h.changed_by,
            "alert_id": h.alert_id,
            "timestamp": h.timestamp.isoformat() if h.timestamp else None
        } for h in history]
    }


@router.post("/risk/rollback")
def rollback_risk(body: RiskActionIn, db: Session = Depends(get_db)):
    """Manager rolls back employee risk to previous checkpoint.
    Requires CEO to have granted this manager risk approval."""
    from models import RiskAuditLog, RiskApproval
    actor = db.query(Employee).filter(Employee.employee_id == body.actor_id).first()
    target = db.query(Employee).filter(Employee.employee_id == body.target_employee_id).first()
    if not actor or not target:
        raise HTTPException(status_code=404, detail="Employee not found")

    # CEO can always rollback; managers need approval
    if actor.dlp_permission != "restricted":
        approval = db.query(RiskApproval).filter(
            RiskApproval.manager_id == body.actor_id,
            RiskApproval.active == True
        ).first()
        if not approval:
            raise HTTPException(status_code=403, detail="Not approved by CEO to adjust risk scores")
        # Manager can only rollback their own team
        if target.manager_id != body.actor_id:
            raise HTTPException(status_code=403, detail="Can only adjust risk for your direct reports")

    # Find the previous score from audit log
    last_entry = db.query(RiskAuditLog).filter(
        RiskAuditLog.employee_id == body.target_employee_id
    ).order_by(RiskAuditLog.timestamp.desc()).first()

    old_score = target.current_risk_score or 0.0
    # Roll back to the score BEFORE the last change, minimum 0
    prev_score = last_entry.old_score if last_entry else 0.0

    db.add(RiskAuditLog(
        employee_id=body.target_employee_id,
        old_score=old_score, new_score=prev_score,
        reason=f"rollback:{body.reason or 'false_positive'}" ,
        changed_by=body.actor_id, alert_id=None
    ))
    target.current_risk_score = prev_score
    target.risk_frozen = False
    db.commit()
    return {"status": "rolled_back", "employee_id": body.target_employee_id,
            "from_score": old_score, "to_score": prev_score}


@router.post("/risk/grant-approval")
def grant_risk_approval(manager_id: str, ceo_id: str, db: Session = Depends(get_db)):
    """CEO grants a manager permission to adjust risk scores."""
    from models import RiskApproval
    ceo = db.query(Employee).filter(Employee.employee_id == ceo_id).first()
    if not ceo or ceo.dlp_permission != "restricted":
        raise HTTPException(status_code=403, detail="Only CEO can grant risk approval")
    mgr = db.query(Employee).filter(Employee.employee_id == manager_id).first()
    if not mgr:
        raise HTTPException(status_code=404, detail="Manager not found")
    existing = db.query(RiskApproval).filter(
        RiskApproval.manager_id == manager_id, RiskApproval.active == True
    ).first()
    if existing:
        return {"status": "already_approved", "manager_id": manager_id}
    db.add(RiskApproval(manager_id=manager_id, granted_by=ceo_id, active=True))
    db.commit()
    return {"status": "approved", "manager_id": manager_id, "granted_by": ceo_id}


@router.post("/risk/revoke-approval")
def revoke_risk_approval(manager_id: str, ceo_id: str, db: Session = Depends(get_db)):
    from models import RiskApproval
    ceo = db.query(Employee).filter(Employee.employee_id == ceo_id).first()
    if not ceo or ceo.dlp_permission != "restricted":
        raise HTTPException(status_code=403, detail="Only CEO can revoke risk approval")
    db.query(RiskApproval).filter(
        RiskApproval.manager_id == manager_id
    ).update({"active": False})
    db.commit()
    return {"status": "revoked", "manager_id": manager_id}


@router.get("/risk/approvals/list")
def list_approvals(ceo_id: str, db: Session = Depends(get_db)):
    from models import RiskApproval
    ceo = db.query(Employee).filter(Employee.employee_id == ceo_id).first()
    if not ceo or ceo.dlp_permission != "restricted":
        raise HTTPException(status_code=403, detail="Only CEO can view approvals")
    approvals = db.query(RiskApproval).filter(RiskApproval.active == True).all()
    return [{"manager_id": a.manager_id,
             "manager_name": (db.query(Employee).filter(Employee.employee_id == a.manager_id).first() or Employee()).name,
             "granted_by": a.granted_by,
             "granted_at": a.granted_at.isoformat() if a.granted_at else None} for a in approvals]


# ── Forensics: decode a canary mark from leaked text ────────────────────────
class ForensicsIn(BaseModel):
    text: str

@router.post("/forensics/decode")
def forensics_decode(body: ForensicsIn, db: Session = Depends(get_db)):
    result = wm_decode(body.text)
    if not result["found"]:
        return {"found": False, "message": "No canary mark detected in this text."}
    if result["tampered"]:
        return {"found": True, "tampered": True,
                "message": "A mark was found but the signature is invalid — it may have been tampered with."}
    emp_id = result["employee_id"]
    emp = db.query(Employee).filter(Employee.employee_id == emp_id).first()
    return {
        "found": True,
        "tampered": False,
        "employee_id": emp_id,
        "employee_name": emp.name if emp else "Unknown",
        "department": emp.department if emp else "Unknown",
        "role": emp.role if emp else "Unknown",
        "file_domain": result["file_domain"],
        "message": f"This document was issued to {emp.name if emp else emp_id} ({emp_id}). The canary signature is genuine.",
    }


# ── Helper ────────────────────────────────────────────────────────────────────
def _fmt_alert(a):
    return {
        "id": a.id, "employee_id": a.employee_id, "module": a.module,
        "event_type": a.event_type,
        "severity": a.severity.value if a.severity else None,
        "risk_score": a.risk_score,
        "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        "status": a.status.value if a.status else None,
        "details": a.details,
    }
