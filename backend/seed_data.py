"""
Seed script — run once from inside backend/ folder.
Usage: python seed_data.py
"""
import sys, os, random, bcrypt
sys.path.insert(0, os.path.dirname(__file__))

from datetime import datetime, timezone, timedelta
from database import SessionLocal, engine, Base
from models import (Employee, EmployeeDomain, DataDomain, LoginEvent,
                    FileEvent, EmployeeBehaviourBaseline, SecurityAlert)
from modules.dlp.classifier import classify_file, get_file_domain
from modules.dlp.detector import analyze_file_event

Base.metadata.create_all(bind=engine)
db = SessionLocal()

def h(pw): return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()

# ── 1. Employees ──────────────────────────────────────────────────────────────
# Structure:
#   EMP001  Arjun Mehta        CEO          restricted   (sees everything)
#   EMP002  Priya Nair         Sales Mgr    confidential (sales dept head)
#   EMP003  Rajan Iyer         Finance Mgr  confidential (finance dept head)
#   EMP004  Sunita Sharma      HR Mgr       confidential (hr dept head)
#   EMP101  Karthik Reddy      Sales Rep    internal     (under Priya)
#   EMP102  Divya Krishnan     Sales Rep    internal     (under Priya)
#   EMP103  Vikram Patel       Finance Exec internal     (under Rajan)
#   EMP104  Meera Joshi        Finance Exec internal     (under Rajan)
#   EMP105  Anil Kumar         HR Exec      internal     (under Sunita)
#   EMP106  Pooja Desai        HR Exec      internal     (under Sunita)

print("[1] Seeding employees...")
employees_data = [
    ("EMP001", "Arjun Mehta",     "Management", "Chief Executive Officer",  "restricted",   "arjun@123"),
    ("EMP002", "Priya Nair",      "Sales",      "Sales Manager",            "confidential", "priya@123"),
    ("EMP003", "Rajan Iyer",      "Finance",    "Finance Manager",          "confidential", "rajan@123"),
    ("EMP004", "Sunita Sharma",   "HR",         "HR Manager",               "confidential", "sunita@123"),
    ("EMP101", "Karthik Reddy",   "Sales",      "Sales Executive",          "internal",     "karthik@123"),
    ("EMP102", "Divya Krishnan",  "Sales",      "Sales Executive",          "internal",     "divya@123"),
    ("EMP103", "Vikram Patel",    "Finance",    "Finance Executive",        "internal",     "vikram@123"),
    ("EMP104", "Meera Joshi",     "Finance",    "Finance Executive",        "internal",     "meera@123"),
    ("EMP105", "Anil Kumar",      "HR",         "HR Executive",             "internal",     "anil@123"),
    ("EMP106", "Pooja Desai",     "HR",         "HR Executive",             "internal",     "pooja@123"),
]

# Clear old employees first for clean reseed
for row in employees_data:
    existing = db.query(Employee).filter(Employee.employee_id == row[0]).first()
    if existing:
        existing.name           = row[1]
        existing.department     = row[2]
        existing.role           = row[3]
        existing.dlp_permission = row[4]
        existing.password_hash  = h(row[5])
    else:
        db.add(Employee(
            employee_id=row[0], name=row[1], department=row[2],
            role=row[3], dlp_permission=row[4], password_hash=h(row[5])
        ))
db.commit()
print("   [OK] Employees done")

# ── 2. Employee domains ───────────────────────────────────────────────────────
print("[2] Seeding employee domains...")
now = datetime.now(timezone.utc)
# CEO sees all domains
# Managers see their dept domain + management
# Employees see only their dept domain
domain_assignments = {
    "EMP001": ["management", "sales", "finance", "hr", "purchases", "it"],
    "EMP002": ["sales", "management"],
    "EMP003": ["finance", "management"],
    "EMP004": ["hr", "management"],
    "EMP101": ["sales"],
    "EMP102": ["sales"],
    "EMP103": ["finance"],
    "EMP104": ["finance"],
    "EMP105": ["hr"],
    "EMP106": ["hr"],
}

# Clear old domain assignments
db.query(EmployeeDomain).delete()
db.commit()

for emp_id, domains in domain_assignments.items():
    assigner = "EMP001" if emp_id.startswith("EMP00") else (
        "EMP002" if db.query(Employee).filter(Employee.employee_id == emp_id).first().department == "Sales" else
        "EMP003" if db.query(Employee).filter(Employee.employee_id == emp_id).first().department == "Finance" else
        "EMP004"
    )
    for domain in domains:
        db.add(EmployeeDomain(employee_id=emp_id, domain=domain, assigned_by=assigner,
                              assigned_at=now - timedelta(days=30)))
db.commit()
print("   [OK] Domains done")

# ── 3. Data domain keywords ───────────────────────────────────────────────────
print("[3] Seeding data domain keywords...")
db.query(DataDomain).delete()
db.commit()
domain_keywords = [
    ("purchase","purchases"),("procurement","purchases"),("vendor","purchases"),
    ("invoice","purchases"),("supplier","purchases"),
    ("sales","sales"),("revenue","sales"),("forecast","sales"),
    ("deal","sales"),("pipeline","sales"),("crm","sales"),
    ("payroll","hr"),("salary","hr"),("hiring","hr"),
    ("appraisal","hr"),("leave","hr"),("recruitment","hr"),
    ("budget","finance"),("audit","finance"),("tax","finance"),
    ("accounting","finance"),("balance","finance"),("quarterly","finance"),
    ("strategy","management"),("board","management"),("policy","management"),
    ("executive","management"),("annual_report","management"),
    ("server","it"),("network","it"),("infrastructure","it"),("software","it"),
]
for kw, domain in domain_keywords:
    db.add(DataDomain(keyword=kw, domain=domain))
db.commit()
print("   [OK] Data domains done")

# ── 4. Login history (60 days) ────────────────────────────────────────────────
print("[4] Seeding login history...")
db.query(LoginEvent).delete()
db.commit()

city_coords = {
    "Bengaluru": (12.9716, 77.5946),
    "Mysuru":    (12.2958, 76.6394),
    "Hyderabad": (17.3850, 78.4867),
    "Chennai":   (13.0827, 80.2707),
    "Mumbai":    (19.0760, 72.8777),
    "Pune":      (18.5204, 73.8567),
}

login_profiles = {
    "EMP001": {"cities": ["Bengaluru","Bengaluru","Mumbai"],    "ips": ["10.0.0.1"],              "hs": 8,  "he": 20},
    "EMP002": {"cities": ["Bengaluru","Bengaluru","Chennai"],   "ips": ["10.0.1.2"],              "hs": 9,  "he": 18},
    "EMP003": {"cities": ["Bengaluru","Bengaluru"],             "ips": ["10.0.1.3"],              "hs": 9,  "he": 18},
    "EMP004": {"cities": ["Bengaluru","Bengaluru","Mysuru"],    "ips": ["10.0.1.4"],              "hs": 9,  "he": 17},
    "EMP101": {"cities": ["Bengaluru"],                         "ips": ["10.0.2.101"],            "hs": 9,  "he": 18},
    "EMP102": {"cities": ["Bengaluru","Bengaluru","Hyderabad"], "ips": ["10.0.2.102"],            "hs": 9,  "he": 18},
    "EMP103": {"cities": ["Bengaluru"],                         "ips": ["10.0.2.103"],            "hs": 10, "he": 18},
    "EMP104": {"cities": ["Bengaluru","Pune"],                  "ips": ["10.0.2.104"],            "hs": 9,  "he": 17},
    "EMP105": {"cities": ["Bengaluru"],                         "ips": ["10.0.2.105"],            "hs": 9,  "he": 17},
    "EMP106": {"cities": ["Bengaluru","Bengaluru","Mysuru"],    "ips": ["10.0.2.106"],            "hs": 9,  "he": 17},
}

now = datetime.now(timezone.utc)
for emp_id, p in login_profiles.items():
    for day in range(60, 0, -1):
        login_time = (now - timedelta(days=day)).replace(
            hour=p["hs"] + random.randint(0,1),
            minute=random.randint(0,59), second=0, microsecond=0)
        city = random.choice(p["cities"])
        coords = city_coords.get(city, (12.9716, 77.5946))
        session_mins = random.randint(360, 540) if random.random() > 0.1 else random.randint(30, 90)
        db.add(LoginEvent(
            employee_id=emp_id, ip_address=random.choice(p["ips"]),
            city=city, latitude=coords[0], longitude=coords[1],
            success=True, timestamp=login_time,
            logout_time=login_time + timedelta(minutes=session_mins),
            session_duration_minutes=float(session_mins),
        ))
        if random.random() < 0.15:
            db.add(LoginEvent(
                employee_id=emp_id, ip_address=random.choice(p["ips"]),
                city=city, latitude=coords[0], longitude=coords[1],
                success=False,
                timestamp=login_time - timedelta(minutes=random.randint(1,5)),
                logout_time=None, session_duration_minutes=None,
            ))
db.commit()
print("   [OK] Login history done")

# ── 5. Behaviour baselines ────────────────────────────────────────────────────
print("[5] Building behaviour baselines...")
db.query(EmployeeBehaviourBaseline).delete()
db.commit()

from collections import Counter
for emp_id, p in login_profiles.items():
    logins = db.query(LoginEvent).filter(LoginEvent.employee_id == emp_id).all()
    usual_cities = [c for c, _ in Counter(l.city for l in logins).most_common(3)]
    domains = [d.domain for d in db.query(EmployeeDomain).filter(EmployeeDomain.employee_id == emp_id).all()]
    db.add(EmployeeBehaviourBaseline(
        employee_id=emp_id,
        avg_daily_downloads=random.uniform(5, 30),
        avg_daily_accesses=random.uniform(10, 50),
        usual_login_hour_start=p["hs"],
        usual_login_hour_end=p["he"],
        usual_cities=usual_cities,
        primary_domains=domains,
    ))
db.commit()
print("   [OK] Baselines done")

# ── 6. Historical file events for ML training ─────────────────────────────────
print("[6] Seeding 60-day file event history...")
db.query(FileEvent).delete()
db.commit()

file_profiles = {
    "EMP001": {"dl":(5,20),  "ac":(10,35), "domains":["management","sales","finance","hr"], "hs":8,  "he":20},
    "EMP002": {"dl":(8,25),  "ac":(15,40), "domains":["sales","management"],                "hs":9,  "he":18},
    "EMP003": {"dl":(6,20),  "ac":(12,35), "domains":["finance","management"],              "hs":9,  "he":18},
    "EMP004": {"dl":(5,18),  "ac":(10,30), "domains":["hr","management"],                  "hs":9,  "he":17},
    "EMP101": {"dl":(5,18),  "ac":(10,30), "domains":["sales"],                            "hs":9,  "he":18},
    "EMP102": {"dl":(4,15),  "ac":(8,25),  "domains":["sales"],                            "hs":9,  "he":18},
    "EMP103": {"dl":(4,15),  "ac":(8,25),  "domains":["finance"],                          "hs":10, "he":18},
    "EMP104": {"dl":(3,12),  "ac":(6,20),  "domains":["finance"],                          "hs":9,  "he":17},
    "EMP105": {"dl":(3,12),  "ac":(6,20),  "domains":["hr"],                               "hs":9,  "he":17},
    "EMP106": {"dl":(3,10),  "ac":(5,18),  "domains":["hr"],                               "hs":9,  "he":17},
}
domain_files = {
    "sales":      "Sales_Report_Q4.xlsx",
    "purchases":  "Purchase_Orders_Nov.xlsx",
    "hr":         "HR_Records_2025.xlsx",
    "finance":    "Finance_Budget_2026.xlsx",
    "management": "Strategy_Doc_2026.pdf",
    "it":         "Network_Infrastructure.pdf",
}

for emp_id, p in file_profiles.items():
    ip = login_profiles[emp_id]["ips"][0]
    for day in range(60, 0, -1):
        event_day = now - timedelta(days=day)
        hour = random.randint(p["hs"], min(p["he"], p["hs"]+3))
        event_time = event_day.replace(hour=hour, minute=random.randint(0,59), second=0, microsecond=0)
        domain = random.choice(p["domains"])
        db.add(FileEvent(
            employee_id=emp_id, file_name=domain_files[domain],
            file_classification="internal", file_domain=domain,
            action="download", destination=None,
            file_count=random.randint(*p["dl"]),
            ip_address=ip, city="Bengaluru", timestamp=event_time,
        ))
        db.add(FileEvent(
            employee_id=emp_id, file_name=domain_files[domain],
            file_classification="internal", file_domain=domain,
            action="access", destination=None,
            file_count=random.randint(*p["ac"]),
            ip_address=ip, city="Bengaluru", timestamp=event_time,
        ))
db.commit()
print("   [OK] Historical file events seeded")

# ── 7. Train ML models ────────────────────────────────────────────────────────
print("[7] Training ML behaviour models...")
from modules.dlp.ml_baseline import train_model, evaluate_model
for emp_id in login_profiles.keys():
    ok = train_model(emp_id, db)
    print(f"   {emp_id}: {'trained' if ok else 'skipped (not enough data)'}")
print("   [OK] ML models saved")

# ── 8. Seed demo alerts ───────────────────────────────────────────────────────
print("[8] Seeding demo security alerts...")
db.query(SecurityAlert).delete()
db.commit()

daytime   = (now - timedelta(days=1)).replace(hour=10, minute=0, second=0, microsecond=0)
nighttime = (now - timedelta(days=1)).replace(hour=2,  minute=0, second=0, microsecond=0)

# Fresh Bengaluru login for EMP102 so impossible_travel fires
db.add(LoginEvent(
    employee_id="EMP102", ip_address="10.0.2.102",
    city="Bengaluru", latitude=12.9716, longitude=77.5946,
    success=True, timestamp=now.replace(hour=9, minute=55, second=0, microsecond=0),
    logout_time=None, session_duration_minutes=None,
))
db.commit()

demo_events = [
    # Normal — no alert
    {"employee_id":"EMP101","file_name":"Sales_Report_Q4.xlsx",         "action":"access",   "destination":None,           "file_count":5,   "city":"Bengaluru","ip_address":"10.0.2.101"},
    {"employee_id":"EMP103","file_name":"Finance_Budget_2026.xlsx",      "action":"download", "destination":None,           "file_count":8,   "city":"Bengaluru","ip_address":"10.0.2.103"},
    # Clearance violation — EMP101 (internal) tries restricted file
    {"employee_id":"EMP101","file_name":"Restricted_Client_Contracts.pdf","action":"download","destination":None,           "file_count":1,   "city":"Bengaluru","ip_address":"10.0.2.101"},
    # Domain violation — EMP101 (sales) tries HR file
    {"employee_id":"EMP101","file_name":"HR_Records_2025.xlsx",          "action":"download", "destination":None,           "file_count":1,   "city":"Bengaluru","ip_address":"10.0.2.101"},
    # Bulk download — EMP103
    {"employee_id":"EMP103","file_name":"Finance_Budget_2026.xlsx",      "action":"download", "destination":None,           "file_count":180, "city":"Bengaluru","ip_address":"10.0.2.103"},
    # External transfer — EMP104
    {"employee_id":"EMP104","file_name":"Finance_Budget_2026.xlsx",      "action":"download", "destination":"personal_drive","file_count":50, "city":"Bengaluru","ip_address":"10.0.2.104"},
    # After hours + new location — EMP102
    {"employee_id":"EMP102","file_name":"Sales_Report_Q4.xlsx",          "action":"download", "destination":None,           "file_count":5,   "city":"Mumbai",   "ip_address":"10.99.0.1", "_night":True},
    # Impossible travel — EMP102 was in Bengaluru at 9:55, now Mumbai
    {"employee_id":"EMP102","file_name":"Sales_Report_Q4.xlsx",          "action":"access",   "destination":None,           "file_count":2,   "city":"Mumbai",   "ip_address":"10.99.0.1"},
]

alert_count = 0
for ev in demo_events:
    event_time = nighttime if ev.get("_night") else daytime
    db.add(FileEvent(
        employee_id=ev["employee_id"], file_name=ev["file_name"],
        file_classification=classify_file(ev["file_name"]),
        file_domain=get_file_domain(ev["file_name"]),
        action=ev["action"], destination=ev.get("destination"),
        file_count=ev["file_count"], ip_address=ev["ip_address"],
        city=ev["city"], timestamp=event_time,
    ))
    db.commit()
    alert_data = analyze_file_event(ev, db, event_time=event_time)
    if alert_data:
        db.add(SecurityAlert(
            employee_id=alert_data["employee_id"], module=alert_data["module"],
            event_type=alert_data["event_type"], severity=alert_data["severity"],
            risk_score=alert_data["risk_score"], status=alert_data["status"],
            details=alert_data["details"],
        ))
        db.commit()
        alert_count += 1
        print(f"   [ALERT] {alert_data['employee_id']} -> {alert_data['event_type']} | {alert_data['severity']} | score:{alert_data['risk_score']}")
    else:
        print(f"   [CLEAN] {ev['employee_id']} -> {ev['file_name']}")

db.close()
print(f"\n[DONE] {alert_count} alerts generated.")
print("\nCredentials:")
print("  EMP001 / arjun@123   — CEO (restricted)")
print("  EMP002 / priya@123   — Sales Manager (confidential)")
print("  EMP003 / rajan@123   — Finance Manager (confidential)")
print("  EMP004 / sunita@123  — HR Manager (confidential)")
print("  EMP101 / karthik@123 — Sales Executive (internal)")
print("  EMP102 / divya@123   — Sales Executive (internal)")
print("  EMP103 / vikram@123  — Finance Executive (internal)")
print("  EMP104 / meera@123   — Finance Executive (internal)")
print("  EMP105 / anil@123    — HR Executive (internal)")
print("  EMP106 / pooja@123   — HR Executive (internal)")
