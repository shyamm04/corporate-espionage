"""Seed Dunder Mifflin demo data into comm_users."""
from __future__ import annotations
import logging
from sqlalchemy.orm import Session
from sqlalchemy import text
from modules.communicator.auth import hash_password

logger = logging.getLogger(__name__)

DEMO_USERS = [
    # admin / regional manager
    {"employee_id": "EMP001", "display_name": "Michael Scott",
     "email": "michael@dundermifflin.com", "department": "Management",
     "role": "Regional Manager", "branch": "Scranton",
     "password": "password", "is_admin": True, "reporting_manager_id": None},
    # assistant (reports to Michael)
    {"employee_id": "EMP002", "display_name": "Dwight Schrute",
     "email": "dwight@dundermifflin.com", "department": "Sales",
     "role": "Assistant Regional Manager", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP001"},
    {"employee_id": "EMP003", "display_name": "Jim Halpert",
     "email": "jim@dundermifflin.com", "department": "Sales",
     "role": "Sales Representative", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP002"},
    {"employee_id": "EMP004", "display_name": "Pam Beesly",
     "email": "pam@dundermifflin.com", "department": "Administration",
     "role": "Receptionist", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP001"},
    {"employee_id": "EMP005", "display_name": "Angela Martin",
     "email": "angela@dundermifflin.com", "department": "Accounting",
     "role": "Head of Accounting", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP001"},
    {"employee_id": "EMP006", "display_name": "Oscar Martinez",
     "email": "oscar@dundermifflin.com", "department": "Accounting",
     "role": "Accountant", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP005"},
    {"employee_id": "EMP007", "display_name": "Kevin Malone",
     "email": "kevin@dundermifflin.com", "department": "Accounting",
     "role": "Accountant", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP005"},
    {"employee_id": "EMP008", "display_name": "Stanley Hudson",
     "email": "stanley@dundermifflin.com", "department": "Sales",
     "role": "Sales Representative", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP002"},
    {"employee_id": "EMP009", "display_name": "Ryan Howard",
     "email": "ryan@dundermifflin.com", "department": "Sales",
     "role": "Temp / Business Dev", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP002"},
    {"employee_id": "EMP010", "display_name": "Toby Flenderson",
     "email": "toby@dundermifflin.com", "department": "HR",
     "role": "HR Representative", "branch": "Scranton",
     "password": "password", "is_admin": False, "reporting_manager_id": "EMP001"},
]


def seed_demo_users(db: Session) -> None:
    existing = db.execute(text("SELECT COUNT(*) FROM comm_users")).scalar()
    if existing > 0:
        logger.info("comm_users already seeded (%d rows) — skipping", existing)
        return
    for u in DEMO_USERS:
        initials = "".join(w[0].upper() for w in u["display_name"].split()[:2])
        db.execute(text("""
            INSERT INTO comm_users
                (employee_id, display_name, email, department, role, branch,
                 avatar_initials, password_hash, is_admin, reporting_manager_id)
            VALUES (:employee_id, :display_name, :email, :department, :role, :branch,
                    :avatar_initials, :password_hash, :is_admin, :reporting_manager_id)
            ON CONFLICT (employee_id) DO NOTHING
        """), {
            **u,
            "avatar_initials": initials,
            "password_hash": hash_password(u["password"]),
        })
    db.commit()
    logger.info("Seeded %d Dunder Mifflin demo users", len(DEMO_USERS))

    # Seed a welcome conversation
    _seed_welcome_conversation(db)


def _seed_welcome_conversation(db: Session) -> None:
    row = db.execute(text("SELECT COUNT(*) FROM comm_conversations")).scalar()
    if row > 0:
        return
    # Create a general announcement channel
    cid_row = db.execute(text("""
        INSERT INTO comm_conversations (type, name, created_by)
        VALUES ('announcement', 'General — Dunder Mifflin Scranton', 'EMP001')
        RETURNING id
    """)).fetchone()
    cid = cid_row[0]
    for u in DEMO_USERS:
        db.execute(text("""
            INSERT INTO comm_members (conversation_id, employee_id, role)
            VALUES (:cid, :eid, :role) ON CONFLICT DO NOTHING
        """), {"cid": cid, "eid": u["employee_id"],
               "role": "admin" if u["is_admin"] else "member"})
    db.execute(text("""
        INSERT INTO comm_messages (conversation_id, sender_id, body)
        VALUES (:cid, 'EMP001', :body)
    """), {"cid": cid, "body":
           "Welcome to Sentinel Communicator! This is the official communication platform for "
           "Dunder Mifflin Scranton. All file transfers are logged and monitored by SENTRA. "
           "That's what she said. — Michael"})
    db.commit()
    logger.info("Welcome conversation seeded")
