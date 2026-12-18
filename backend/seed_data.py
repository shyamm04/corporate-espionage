"""
Run this once to populate the DB with demo data for the hackathon presentation.
Usage: python seed_data.py  (run from inside backend/ folder)
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from database import SessionLocal
from models import Employee, FileEvent, SecurityAlert
from modules.dlp.detector import analyze_file_event
from modules.dlp.classifier import classify_file

db = SessionLocal()

# 1. Seed employees
employees = [
    Employee(employee_id="EMP101", name="Michael Scott",  department="Management", role="Regional Manager",   dlp_permission="restricted"),
    Employee(employee_id="EMP102", name="Dwight Schrute", department="Sales",      role="Assistant Manager",  dlp_permission="confidential"),
    Employee(employee_id="EMP103", name="Jim Halpert",    department="Sales",      role="Sales Rep",           dlp_permission="internal"),
    Employee(employee_id="EMP104", name="Ryan Howard",    department="Temp",       role="Business Dev",        dlp_permission="internal"),
    Employee(employee_id="EMP105", name="Angela Martin",  department="Accounting", role="Senior Accountant",   dlp_permission="confidential"),
]
for emp in employees:
    existing = db.query(Employee).filter(Employee.employee_id == emp.employee_id).first()
    if not existing:
        db.add(emp)
db.commit()
print("[OK] Employees seeded")

# 2. Seed file events + auto-generate alerts
demo_events = [
    {"employee_id": "EMP104", "file_name": "Confidential_Sales_Q4.xlsx",      "action": "download", "destination": "personal_email", "file_count": 200},
    {"employee_id": "EMP102", "file_name": "Restricted_Client_Contracts.pdf", "action": "download", "destination": "usb",            "file_count": 50},
    {"employee_id": "EMP105", "file_name": "Payroll_2025_Confidential.xlsx",  "action": "download", "destination": None,             "file_count": 10},
    {"employee_id": "EMP103", "file_name": "Internal_Draft_Report.docx",      "action": "access",   "destination": None,             "file_count": 1},
    {"employee_id": "EMP101", "file_name": "Public_Newsletter.pdf",           "action": "access",   "destination": None,             "file_count": 1},
    {"employee_id": "EMP104", "file_name": "Revenue_Forecast_2026.xlsx",      "action": "download", "destination": "gdrive",         "file_count": 75},
]

for ev in demo_events:
    db_event = FileEvent(
        employee_id=ev["employee_id"],
        file_name=ev["file_name"],
        file_classification=classify_file(ev["file_name"]),
        action=ev["action"],
        destination=ev["destination"],
        file_count=ev["file_count"],
    )
    db.add(db_event)
    db.commit()

    alert_data = analyze_file_event(ev, db)
    if alert_data:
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
        print(f"[ALERT] {alert_data['employee_id']} -> {alert_data['event_type']} ({alert_data['severity']})")
    else:
        print(f"[CLEAN] {ev['employee_id']} -> {ev['file_name']}")

db.close()
print("\n[DONE] Demo data seeded. Start the server and check /dlp/alerts")
