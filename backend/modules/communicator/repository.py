"""All DB read/write for Sentinel Communicator. No ORM — raw SQL via SQLAlchemy text()."""
from __future__ import annotations
import json, logging, uuid
from datetime import datetime
from typing import Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import text

from modules.communicator.auth import hash_password

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════
# USERS
# ═══════════════════════════════════════════

def get_user(db: Session, employee_id: str) -> Optional[dict]:
    row = db.execute(text("SELECT * FROM comm_users WHERE employee_id=:eid"),
                     {"eid": employee_id}).mappings().fetchone()
    return dict(row) if row else None


def get_all_users(db: Session) -> list[dict]:
    rows = db.execute(text("SELECT * FROM comm_users WHERE is_active=TRUE ORDER BY display_name")).mappings().all()
    return [dict(r) for r in rows]


def create_user(db: Session, data: dict) -> dict:
    initials = "".join(w[0].upper() for w in data["display_name"].split()[:2])
    db.execute(text("""
        INSERT INTO comm_users (employee_id, display_name, email, department, role, branch,
                                avatar_initials, password_hash, is_admin, reporting_manager_id)
        VALUES (:employee_id, :display_name, :email, :department, :role, :branch,
                :avatar_initials, :password_hash, :is_admin, :reporting_manager_id)
        ON CONFLICT (employee_id) DO NOTHING
    """), {
        "employee_id": data["employee_id"],
        "display_name": data["display_name"],
        "email": data.get("email"),
        "department": data.get("department"),
        "role": data.get("role"),
        "branch": data.get("branch", "Scranton"),
        "avatar_initials": initials,
        "password_hash": hash_password(data["password"]),
        "is_admin": data.get("is_admin", False),
        "reporting_manager_id": data.get("reporting_manager_id"),
    })
    db.commit()
    return get_user(db, data["employee_id"])


def update_last_seen(db: Session, employee_id: str) -> None:
    db.execute(text("UPDATE comm_users SET last_seen=NOW() WHERE employee_id=:eid"),
               {"eid": employee_id})
    db.commit()


# ═══════════════════════════════════════════
# CONVERSATIONS
# ═══════════════════════════════════════════

def get_conversations_for_user(db: Session, employee_id: str) -> list[dict]:
    rows = db.execute(text("""
        SELECT c.id, c.type, c.name, c.created_at,
               (SELECT body FROM comm_messages m
                WHERE m.conversation_id=c.id AND m.deleted_at IS NULL
                ORDER BY m.created_at DESC LIMIT 1) AS last_message,
               (SELECT created_at FROM comm_messages m
                WHERE m.conversation_id=c.id AND m.deleted_at IS NULL
                ORDER BY m.created_at DESC LIMIT 1) AS last_message_at,
               (SELECT COUNT(*) FROM comm_messages m
                WHERE m.conversation_id=c.id
                  AND m.sender_id != :eid
                  AND m.deleted_at IS NULL
                  AND NOT EXISTS (SELECT 1 FROM comm_read_receipts rr
                                  WHERE rr.message_id=m.id AND rr.employee_id=:eid)
               ) AS unread_count
        FROM comm_conversations c
        JOIN comm_members mb ON mb.conversation_id=c.id
        WHERE mb.employee_id=:eid AND c.is_active=TRUE
        ORDER BY last_message_at DESC NULLS LAST
    """), {"eid": employee_id}).mappings().all()
    result = []
    for r in rows:
        d = dict(r)
        d["members"] = get_conversation_members(db, d["id"])
        result.append(d)
    return result


def get_conversation_members(db: Session, conversation_id: int) -> list[dict]:
    rows = db.execute(text("""
        SELECT u.employee_id, u.display_name, u.email, u.department, u.role,
               u.branch, u.avatar_initials, u.is_active, u.reporting_manager_id, u.last_seen
        FROM comm_members mb
        JOIN comm_users u ON u.employee_id=mb.employee_id
        WHERE mb.conversation_id=:cid
    """), {"cid": conversation_id}).mappings().all()
    return [dict(r) for r in rows]


def find_direct_conversation(db: Session, a: str, b: str) -> Optional[int]:
    row = db.execute(text("""
        SELECT c.id FROM comm_conversations c
        JOIN comm_members m1 ON m1.conversation_id=c.id AND m1.employee_id=:a
        JOIN comm_members m2 ON m2.conversation_id=c.id AND m2.employee_id=:b
        WHERE c.type='direct' AND c.is_active=TRUE
        LIMIT 1
    """), {"a": a, "b": b}).fetchone()
    return row[0] if row else None


def create_conversation(db: Session, type_: str, name: Optional[str],
                        creator_id: str, member_ids: list[str]) -> int:
    row = db.execute(text("""
        INSERT INTO comm_conversations (type, name, created_by)
        VALUES (:type, :name, :creator) RETURNING id
    """), {"type": type_, "name": name, "creator": creator_id}).fetchone()
    conv_id = row[0]
    all_members = list({creator_id} | set(member_ids))
    for eid in all_members:
        db.execute(text("""
            INSERT INTO comm_members (conversation_id, employee_id, role)
            VALUES (:cid, :eid, :role)
            ON CONFLICT (conversation_id, employee_id) DO NOTHING
        """), {"cid": conv_id, "eid": eid,
               "role": "admin" if eid == creator_id else "member"})
    db.commit()
    return conv_id


def is_conversation_member(db: Session, conv_id: int, employee_id: str) -> bool:
    row = db.execute(text("""
        SELECT 1 FROM comm_members WHERE conversation_id=:cid AND employee_id=:eid
    """), {"cid": conv_id, "eid": employee_id}).fetchone()
    return row is not None


# ═══════════════════════════════════════════
# MESSAGES
# ═══════════════════════════════════════════

def get_messages(db: Session, conv_id: int, limit: int = 50, offset: int = 0) -> list[dict]:
    rows = db.execute(text("""
        SELECT m.id, m.conversation_id, m.sender_id, u.display_name AS sender_name,
               u.avatar_initials AS sender_initials,
               m.body, m.reply_to_id, m.edited_at, m.deleted_at, m.created_at
        FROM comm_messages m
        JOIN comm_users u ON u.employee_id=m.sender_id
        WHERE m.conversation_id=:cid
        ORDER BY m.created_at ASC
        LIMIT :limit OFFSET :offset
    """), {"cid": conv_id, "limit": limit, "offset": offset}).mappings().all()
    result = []
    for r in rows:
        d = dict(r)
        # read receipts
        rr = db.execute(text("""
            SELECT employee_id FROM comm_read_receipts WHERE message_id=:mid
        """), {"mid": d["id"]}).fetchall()
        d["read_by"] = [x[0] for x in rr]
        # attached transfer
        t_row = db.execute(text("""
            SELECT id, transfer_id::text, file_name, status, file_size
            FROM comm_file_transfers WHERE message_id=:mid LIMIT 1
        """), {"mid": d["id"]}).mappings().fetchone()
        d["transfer"] = dict(t_row) if t_row else None
        result.append(d)
    return result


def insert_message(db: Session, conv_id: int, sender_id: str,
                   body: str, reply_to_id: Optional[int] = None,
                   transfer_id: Optional[int] = None) -> dict:
    row = db.execute(text("""
        INSERT INTO comm_messages (conversation_id, sender_id, body, reply_to_id)
        VALUES (:cid, :sender, :body, :reply) RETURNING id, created_at
    """), {"cid": conv_id, "sender": sender_id,
           "body": body, "reply": reply_to_id}).fetchone()
    msg_id, created_at = row
    if transfer_id:
        db.execute(text("UPDATE comm_file_transfers SET message_id=:mid WHERE id=:tid"),
                   {"mid": msg_id, "tid": transfer_id})
    db.commit()
    return {"id": msg_id, "created_at": created_at}


def mark_read(db: Session, message_ids: list[int], employee_id: str) -> None:
    for mid in message_ids:
        db.execute(text("""
            INSERT INTO comm_read_receipts (message_id, employee_id)
            VALUES (:mid, :eid) ON CONFLICT DO NOTHING
        """), {"mid": mid, "eid": employee_id})
    db.commit()


# ═══════════════════════════════════════════
# FILE TRANSFERS
# ═══════════════════════════════════════════

TERMINAL_STATES = {"TRANSFERRED", "REJECTED", "FAILED", "CANCELLED"}
PROCESSING_STATES = {"QUEUED", "SCANNING", "PROCESSING", "AWAITING_APPROVAL", "TRANSFERRING"}

VALID_TRANSITIONS: dict[str, list[str]] = {
    "UPLOADED":          ["QUEUED", "CANCELLED"],
    "QUEUED":            ["SCANNING", "CANCELLED", "FAILED"],
    "SCANNING":          ["PROCESSING", "REJECTED", "FAILED"],
    "PROCESSING":        ["AWAITING_APPROVAL", "APPROVED", "REJECTED", "FAILED"],
    "AWAITING_APPROVAL": ["APPROVED", "REJECTED", "CANCELLED"],
    "APPROVED":          ["TRANSFERRING", "FAILED"],
    "TRANSFERRING":      ["TRANSFERRED", "FAILED"],
    "TRANSFERRED":       [],
    "REJECTED":          [],
    "FAILED":            ["QUEUED"],    # retry
    "CANCELLED":         [],
}


def create_transfer(db: Session, data: dict) -> dict:
    row = db.execute(text("""
        INSERT INTO comm_file_transfers
            (sender_id, recipient_id, department, file_name, file_size,
             mime_type, sha256, storage_path, status, dlp_result, idempotency_key)
        VALUES (:sender_id, :recipient_id, :department, :file_name, :file_size,
                :mime_type, :sha256, :storage_path, 'UPLOADED', CAST(:dlp_result AS jsonb), :idempotency_key)
        RETURNING id
    """), {
        "sender_id":       data["sender_id"],
        "recipient_id":    data.get("recipient_id"),
        "department":      data.get("department"),
        "file_name":       data["file_name"],
        "file_size":       data["file_size"],
        "mime_type":       data.get("mime_type"),
        "sha256":          data["sha256"],
        "storage_path":    data.get("storage_path"),
        "dlp_result":      json.dumps(data.get("dlp_result", {})),
        "idempotency_key": data.get("idempotency_key"),
    }).fetchone()
    tid = row[0]
    _record_transition(db, tid, None, "UPLOADED", data["sender_id"], "File uploaded")
    db.commit()
    return get_transfer(db, tid)


def transition_transfer(db: Session, transfer_id: int, to_status: str,
                        actor_id: Optional[str] = None, reason: Optional[str] = None,
                        extra: Optional[dict] = None) -> dict:
    row = db.execute(text("SELECT status FROM comm_file_transfers WHERE id=:tid FOR UPDATE"),
                     {"tid": transfer_id}).fetchone()
    if not row:
        raise ValueError(f"Transfer {transfer_id} not found")
    from_status = row[0]
    allowed = VALID_TRANSITIONS.get(from_status, [])
    if to_status not in allowed:
        raise ValueError(f"Invalid transition {from_status} → {to_status}. Allowed: {allowed}")

    updates: dict[str, Any] = {"status": to_status, "updated_at": datetime.utcnow(), "tid": transfer_id}
    extra_sql = ""
    if extra:
        if "dlp_result" in extra:
            updates["dlp_result"] = json.dumps(extra["dlp_result"])
            extra_sql += ", dlp_result = CAST(:dlp_result AS jsonb)"
        if "rejection_reason" in extra:
            updates["rejection_reason"] = extra["rejection_reason"]
            extra_sql += ", rejection_reason = :rejection_reason"
        if "approved_by" in extra:
            updates["approved_by"] = extra["approved_by"]
            extra_sql += ", approved_by = :approved_by"

    db.execute(text(f"""
        UPDATE comm_file_transfers SET status=:status, updated_at=:updated_at {extra_sql}
        WHERE id=:tid
    """), updates)
    _record_transition(db, transfer_id, from_status, to_status, actor_id, reason)
    db.commit()
    return get_transfer(db, transfer_id)


def _record_transition(db: Session, transfer_id: int, from_status: Optional[str],
                       to_status: str, actor_id: Optional[str], reason: Optional[str]) -> None:
    db.execute(text("""
        INSERT INTO comm_transfer_history (transfer_id, from_status, to_status, actor_id, reason)
        VALUES (:tid, :from, :to, :actor, :reason)
    """), {"tid": transfer_id, "from": from_status, "to": to_status,
           "actor": actor_id, "reason": reason})


def get_transfer(db: Session, transfer_id: int) -> Optional[dict]:
    row = db.execute(text("""
        SELECT t.*, s.display_name AS sender_name, r.display_name AS recipient_name
        FROM comm_file_transfers t
        LEFT JOIN comm_users s ON s.employee_id=t.sender_id
        LEFT JOIN comm_users r ON r.employee_id=t.recipient_id
        WHERE t.id=:tid
    """), {"tid": transfer_id}).mappings().fetchone()
    if not row:
        return None
    d = dict(row)
    d["transfer_id"] = str(d["transfer_id"])
    # history
    hist = db.execute(text("""
        SELECT from_status, to_status, actor_id, reason, created_at
        FROM comm_transfer_history WHERE transfer_id=:tid ORDER BY created_at
    """), {"tid": transfer_id}).mappings().all()
    d["history"] = [dict(h) for h in hist]
    return d


def list_transfers(db: Session, filters: dict) -> list[dict]:
    where = ["1=1"]
    params: dict = {}
    if filters.get("sender_id"):
        where.append("t.sender_id=:sender_id"); params["sender_id"] = filters["sender_id"]
    if filters.get("recipient_id"):
        where.append("t.recipient_id=:recipient_id"); params["recipient_id"] = filters["recipient_id"]
    if filters.get("status"):
        where.append("t.status=:status"); params["status"] = filters["status"]
    rows = db.execute(text(f"""
        SELECT t.id, t.transfer_id::text, t.sender_id, s.display_name AS sender_name,
               t.recipient_id, r.display_name AS recipient_name,
               t.file_name, t.file_size, t.status, t.created_at, t.updated_at,
               t.dlp_result, t.rejection_reason, t.sha256
        FROM comm_file_transfers t
        LEFT JOIN comm_users s ON s.employee_id=t.sender_id
        LEFT JOIN comm_users r ON r.employee_id=t.recipient_id
        WHERE {' AND '.join(where)}
        ORDER BY t.created_at DESC LIMIT 100
    """), params).mappings().all()
    return [dict(r) for r in rows]


def get_transfer_stats(db: Session, employee_id: Optional[str] = None) -> dict:
    scope_sql = "AND sender_id=:eid" if employee_id else ""
    params: dict = {}
    if employee_id:
        params["eid"] = employee_id
    row = db.execute(text(f"""
        SELECT
          COUNT(*)                                                        AS total,
          COUNT(*) FILTER (WHERE status='TRANSFERRED')                   AS transferred,
          COUNT(*) FILTER (WHERE status='REJECTED')                      AS rejected,
          COUNT(*) FILTER (WHERE status IN ('QUEUED','SCANNING','PROCESSING',
                                            'AWAITING_APPROVAL','TRANSFERRING')) AS processing,
          COUNT(*) FILTER (WHERE status='FAILED')                        AS failed,
          COUNT(*) FILTER (WHERE status='CANCELLED')                     AS cancelled,
          COUNT(*) FILTER (WHERE status='AWAITING_APPROVAL')             AS awaiting_approval
        FROM comm_file_transfers WHERE 1=1 {scope_sql}
    """), params).mappings().fetchone()
    return dict(row) if row else {}


# ═══════════════════════════════════════════
# NOTIFICATIONS
# ═══════════════════════════════════════════

def create_notification(db: Session, employee_id: str, type_: str, payload: dict) -> None:
    db.execute(text("""
        INSERT INTO comm_notifications (employee_id, type, payload)
        VALUES (:eid, :type, CAST(:payload AS jsonb))
    """), {"eid": employee_id, "type": type_, "payload": json.dumps(payload)})
    db.commit()


def get_notifications(db: Session, employee_id: str, unread_only: bool = True) -> list[dict]:
    where = "read_at IS NULL AND" if unread_only else ""
    rows = db.execute(text(f"""
        SELECT * FROM comm_notifications
        WHERE {where} employee_id=:eid
        ORDER BY created_at DESC LIMIT 50
    """), {"eid": employee_id}).mappings().all()
    return [dict(r) for r in rows]


def mark_notification_read(db: Session, notif_id: int, employee_id: str) -> None:
    db.execute(text("""
        UPDATE comm_notifications SET read_at=NOW()
        WHERE id=:id AND employee_id=:eid
    """), {"id": notif_id, "eid": employee_id})
    db.commit()


# ═══════════════════════════════════════════
# AUDIT
# ═══════════════════════════════════════════

def audit(db: Session, actor_id: Optional[str], action: str,
          target_type: Optional[str] = None, target_id: Optional[str] = None,
          details: Optional[dict] = None) -> None:
    db.execute(text("""
        INSERT INTO comm_audit_logs (actor_id, action, target_type, target_id, details)
        VALUES (:actor, :action, :tt, :ti, CAST(:details AS jsonb))
    """), {"actor": actor_id, "action": action, "tt": target_type,
           "ti": target_id, "details": json.dumps(details or {})})
    db.commit()


# ═══════════════════════════════════════════
# SENTRA sessions
# ═══════════════════════════════════════════

def get_or_create_sentra_session(db: Session, employee_id: str,
                                 session_id: Optional[str] = None) -> str:
    if session_id:
        row = db.execute(text("SELECT session_id FROM comm_sentra_sessions WHERE session_id=:sid"),
                         {"sid": session_id}).fetchone()
        if row:
            return session_id
    new_sid = str(uuid.uuid4())
    db.execute(text("""
        INSERT INTO comm_sentra_sessions (employee_id, session_id)
        VALUES (:eid, :sid)
    """), {"eid": employee_id, "sid": new_sid})
    db.commit()
    return new_sid


def add_sentra_message(db: Session, session_id: str, role: str, content: str) -> None:
    db.execute(text("""
        INSERT INTO comm_sentra_messages (session_id, role, content)
        VALUES (:sid, :role, :content)
    """), {"sid": session_id, "role": role, "content": content})
    db.commit()


def get_sentra_history(db: Session, session_id: str) -> list[dict]:
    rows = db.execute(text("""
        SELECT role, content, created_at FROM comm_sentra_messages
        WHERE session_id=:sid ORDER BY created_at ASC LIMIT 50
    """), {"sid": session_id}).mappings().all()
    return [dict(r) for r in rows]
