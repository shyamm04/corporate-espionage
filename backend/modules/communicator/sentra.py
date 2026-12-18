"""SENTRA — database-grounded query tools. No hallucination."""
from __future__ import annotations
import re, logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import text

logger = logging.getLogger(__name__)

# ── Date helpers ──────────────────────────────────────────────

def _today_range():
    now = datetime.utcnow()
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return start, now

def _week_range():
    now = datetime.utcnow()
    start = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    return start, now

# ── Approved query tools ──────────────────────────────────────

def tool_transfer_counts(db: Session, employee_id: Optional[str],
                         date_range: Optional[tuple] = None) -> dict:
    """Q1-3, 8: transfer counts by status."""
    where_parts = ["1=1"]
    params: dict = {}
    if employee_id:
        where_parts.append("sender_id=:eid"); params["eid"] = employee_id
    if date_range:
        where_parts.append("created_at >= :start AND created_at <= :end")
        params["start"], params["end"] = date_range[0], date_range[1]
    where = " AND ".join(where_parts)
    row = db.execute(text(f"""
        SELECT
          COUNT(*)                                                        AS total,
          COUNT(*) FILTER (WHERE status='TRANSFERRED')                   AS transferred,
          COUNT(*) FILTER (WHERE status='REJECTED')                      AS rejected,
          COUNT(*) FILTER (WHERE status IN ('QUEUED','SCANNING','PROCESSING',
                                            'AWAITING_APPROVAL','TRANSFERRING')) AS processing,
          COUNT(*) FILTER (WHERE status='FAILED')                        AS failed,
          COUNT(*) FILTER (WHERE status='CANCELLED')                     AS cancelled,
          COUNT(*) FILTER (WHERE status='AWAITING_APPROVAL')             AS awaiting_approval,
          COUNT(*) FILTER (WHERE dlp_result->>'status'='REJECTED')       AS dlp_blocked
        FROM comm_file_transfers WHERE {where}
    """), params).mappings().fetchone()
    return {
        "data": dict(row) if row else {},
        "count": int(row["total"]) if row else 0,
        "as_of": datetime.utcnow().isoformat(),
        "filters": {"employee_id": employee_id, "date_range": str(date_range)},
    }


def tool_transfers_by_employee(db: Session, target_employee_id: str,
                                requester_id: str, is_admin: bool) -> dict:
    """Q4, 5: transfers for a specific employee (self or admin only)."""
    if not is_admin and target_employee_id != requester_id:
        return {"error": "Unauthorized: you may only view your own transfers.", "data": [], "count": 0}
    rows = db.execute(text("""
        SELECT t.id, t.transfer_id::text, t.file_name, t.status, t.created_at,
               t.recipient_id, r.display_name AS recipient_name, t.dlp_result
        FROM comm_file_transfers t
        LEFT JOIN comm_users r ON r.employee_id=t.recipient_id
        WHERE t.sender_id=:eid OR t.recipient_id=:eid
        ORDER BY t.created_at DESC LIMIT 20
    """), {"eid": target_employee_id}).mappings().all()
    return {"data": [dict(r) for r in rows], "count": len(rows),
            "as_of": datetime.utcnow().isoformat(), "filters": {"employee_id": target_employee_id}}


def tool_pending_approvals(db: Session, requester_id: str, is_admin: bool) -> dict:
    """Q6: transfers awaiting manager approval."""
    # Manager sees transfers from their direct reports; admin sees all
    if is_admin:
        rows = db.execute(text("""
            SELECT t.id, t.transfer_id::text, t.file_name, t.sender_id,
                   s.display_name AS sender_name, t.created_at, t.file_size
            FROM comm_file_transfers t
            LEFT JOIN comm_users s ON s.employee_id=t.sender_id
            WHERE t.status='AWAITING_APPROVAL'
            ORDER BY t.created_at ASC
        """)).mappings().all()
    else:
        rows = db.execute(text("""
            SELECT t.id, t.transfer_id::text, t.file_name, t.sender_id,
                   s.display_name AS sender_name, t.created_at, t.file_size
            FROM comm_file_transfers t
            JOIN comm_users s ON s.employee_id=t.sender_id
            WHERE t.status='AWAITING_APPROVAL'
              AND s.reporting_manager_id=:eid
            ORDER BY t.created_at ASC
        """), {"eid": requester_id}).mappings().all()
    return {"data": [dict(r) for r in rows], "count": len(rows),
            "as_of": datetime.utcnow().isoformat(), "filters": {}}


def tool_dept_pending(db: Session) -> dict:
    """Q7: which department has the most pending transfers."""
    rows = db.execute(text("""
        SELECT department, COUNT(*) AS pending_count
        FROM comm_file_transfers
        WHERE status IN ('QUEUED','SCANNING','PROCESSING','AWAITING_APPROVAL','TRANSFERRING')
          AND department IS NOT NULL
        GROUP BY department
        ORDER BY pending_count DESC
    """)).mappings().all()
    return {"data": [dict(r) for r in rows], "count": len(rows),
            "as_of": datetime.utcnow().isoformat(), "filters": {}}


def tool_reporting_manager(db: Session, employee_id: str) -> dict:
    """Q10: who is someone's reporting manager."""
    row = db.execute(text("""
        SELECT u.employee_id, u.display_name, u.role, u.department,
               m.employee_id AS manager_id, m.display_name AS manager_name,
               m.role AS manager_role
        FROM comm_users u
        LEFT JOIN comm_users m ON m.employee_id=u.reporting_manager_id
        WHERE u.employee_id=:eid
    """), {"eid": employee_id}).mappings().fetchone()
    if not row:
        return {"error": f"Employee {employee_id} not found.", "data": None}
    return {"data": dict(row), "as_of": datetime.utcnow().isoformat()}


def tool_org_hierarchy(db: Session) -> dict:
    """Q11: full org hierarchy."""
    rows = db.execute(text("""
        SELECT employee_id, display_name, role, department, reporting_manager_id
        FROM comm_users WHERE is_active=TRUE ORDER BY display_name
    """)).mappings().all()
    users = [dict(r) for r in rows]
    # Build tree
    by_id = {u["employee_id"]: {**u, "reports": []} for u in users}
    roots = []
    for u in by_id.values():
        mgr = u.get("reporting_manager_id")
        if mgr and mgr in by_id:
            by_id[mgr]["reports"].append(u)
        elif not mgr:
            roots.append(u)
    return {"data": roots, "count": len(users), "as_of": datetime.utcnow().isoformat()}


def tool_unread_messages(db: Session, employee_id: str) -> dict:
    """Q12: unread messages for the current user."""
    rows = db.execute(text("""
        SELECT m.id, m.body, m.created_at, m.sender_id,
               u.display_name AS sender_name,
               c.id AS conversation_id, c.name AS conversation_name, c.type AS conversation_type
        FROM comm_messages m
        JOIN comm_users u ON u.employee_id=m.sender_id
        JOIN comm_conversations c ON c.id=m.conversation_id
        JOIN comm_members mb ON mb.conversation_id=c.id AND mb.employee_id=:eid
        WHERE m.sender_id != :eid
          AND m.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM comm_read_receipts rr
                          WHERE rr.message_id=m.id AND rr.employee_id=:eid)
        ORDER BY m.created_at DESC LIMIT 20
    """), {"eid": employee_id}).mappings().all()
    return {"data": [dict(r) for r in rows], "count": len(rows),
            "as_of": datetime.utcnow().isoformat()}


def tool_messages_from_manager(db: Session, employee_id: str) -> dict:
    """Q13: messages from this employee's direct manager."""
    mgr_row = db.execute(text("""
        SELECT reporting_manager_id FROM comm_users WHERE employee_id=:eid
    """), {"eid": employee_id}).fetchone()
    if not mgr_row or not mgr_row[0]:
        return {"data": [], "count": 0, "note": "No reporting manager configured.",
                "as_of": datetime.utcnow().isoformat()}
    mgr_id = mgr_row[0]
    rows = db.execute(text("""
        SELECT m.id, m.body, m.created_at, m.sender_id, u.display_name AS sender_name,
               c.id AS conversation_id, c.name AS conversation_name
        FROM comm_messages m
        JOIN comm_users u ON u.employee_id=m.sender_id
        JOIN comm_conversations c ON c.id=m.conversation_id
        JOIN comm_members mb ON mb.conversation_id=c.id AND mb.employee_id=:me
        WHERE m.sender_id=:mgr AND m.deleted_at IS NULL
        ORDER BY m.created_at DESC LIMIT 20
    """), {"me": employee_id, "mgr": mgr_id}).mappings().all()
    return {"data": [dict(r) for r in rows], "count": len(rows),
            "as_of": datetime.utcnow().isoformat(), "filters": {"manager_id": mgr_id}}


def tool_incidents_for_transfer(db: Session, transfer_id_str: str,
                                 requester_id: str, is_admin: bool) -> dict:
    """Q14: security incidents associated with a transfer."""
    row = db.execute(text("""
        SELECT id, sender_id FROM comm_file_transfers
        WHERE transfer_id::text=:tid OR id::text=:tid
    """), {"tid": transfer_id_str}).mappings().fetchone()
    if not row:
        return {"error": f"Transfer '{transfer_id_str}' not found.", "data": None}
    if not is_admin and row["sender_id"] != requester_id:
        return {"error": "Unauthorized.", "data": None}
    alerts = db.execute(text("""
        SELECT id, event_type, severity, status, timestamp, details
        FROM security_alerts
        WHERE employee_id=(SELECT sender_id FROM comm_file_transfers WHERE id=:tid)
        ORDER BY timestamp DESC LIMIT 10
    """), {"tid": row["id"]}).mappings().all()
    return {"data": [dict(a) for a in alerts], "count": len(alerts),
            "as_of": datetime.utcnow().isoformat()}


# ── Intent router (keyword-based, no LLM required) ───────────

def route_question(question: str) -> str:
    q = question.lower()
    if re.search(r"transferred.*(today|this week|files)", q) or "how many.*transferred" in q:
        return "transfer_counts"
    if re.search(r"rejected.*(today|this week|files)|how many.*rejected", q):
        return "transfer_counts_rejected"
    if "processing" in q or "pending" in q and "file" in q:
        return "transfer_counts_processing"
    if "awaiting.*approval" in q or "approval" in q and "transfer" in q:
        return "pending_approvals"
    if re.search(r"which.*(department|dept).*pending", q):
        return "dept_pending"
    if re.search(r"file.*(status|transfer).*(emp|employee|emp\d+)", q):
        return "transfers_by_employee"
    if re.search(r"who.*(sent|received).*file", q):
        return "transfers_by_employee"
    if re.search(r"block.*dlp|dlp.*block|dlp.*reject", q):
        return "dlp_blocked"
    if re.search(r"reporting manager|who is.*manager|manager.*michael|michael.*manager", q):
        return "reporting_manager"
    if re.search(r"org.*hierarch|hierarch|org.*chart|report.*structure", q):
        return "org_hierarchy"
    if "unread" in q and "message" in q:
        return "unread_messages"
    if "message.*manager" in q or "manager.*message" in q:
        return "messages_from_manager"
    if "incident" in q or "security.*transfer" in q or "transfer.*incident" in q:
        return "incidents_for_transfer"
    if "file" in q and ("today" in q or "week" in q or "department" in q or "transfer" in q):
        return "transfer_counts"
    return "unknown"


def dispatch(db: Session, question: str, user: dict) -> dict:
    """Route a natural language question to the correct query tool."""
    employee_id = user["employee_id"]
    is_admin = user.get("is_admin", False)
    intent = route_question(question)
    q = question.lower()

    # Extract optional employee ID from question (e.g. "EMP104")
    emp_match = re.search(r"\bemp\d+\b", q, re.IGNORECASE)
    target_emp = emp_match.group(0).upper() if emp_match else employee_id

    # Extract date range hints
    date_range = None
    if "today" in q:
        date_range = _today_range()
    elif "this week" in q or "week" in q:
        date_range = _week_range()

    if intent == "transfer_counts":
        result = tool_transfer_counts(db, employee_id if not is_admin else None, date_range)
        v = result["data"]
        label = "today" if date_range == _today_range() else ("this week" if date_range else "all time")
        answer = (
            f"📊 **File Transfer Summary** ({label})\n\n"
            f"• ✅ Successfully transferred: **{v.get('transferred', 0)}**\n"
            f"• ❌ Rejected: **{v.get('rejected', 0)}**\n"
            f"• ⏳ Currently processing: **{v.get('processing', 0)}**\n"
            f"• 💥 Failed: **{v.get('failed', 0)}**\n"
            f"• 🚫 Cancelled: **{v.get('cancelled', 0)}**\n"
            f"• 📁 Total unique transfers: **{v.get('total', 0)}**"
        )
    elif intent == "transfer_counts_rejected":
        result = tool_transfer_counts(db, employee_id if not is_admin else None, date_range)
        v = result["data"]
        answer = f"❌ **{v.get('rejected', 0)}** file transfer(s) were rejected ({('today' if date_range else 'in total')})."
    elif intent == "transfer_counts_processing":
        result = tool_transfer_counts(db, employee_id if not is_admin else None, date_range)
        v = result["data"]
        answer = (
            f"⏳ **{v.get('processing', 0)}** file transfer(s) are currently processing.\n"
            f"Of those, **{v.get('awaiting_approval', 0)}** are awaiting manager approval."
        )
    elif intent == "pending_approvals":
        result = tool_pending_approvals(db, employee_id, is_admin)
        d = result["data"]
        answer = f"⏳ **{len(d)} transfer(s) awaiting approval:**\n\n"
        for t in d[:10]:
            answer += f"• {t['file_name']} from **{t.get('sender_name', t['sender_id'])}** (ID: {t['id']})\n"
        if not d:
            answer = "✅ No transfers are currently awaiting approval."
    elif intent == "dept_pending":
        result = tool_dept_pending(db)
        d = result["data"]
        answer = "📂 **Pending transfers by department:**\n\n"
        for row in d[:10]:
            answer += f"• **{row['department']}**: {row['pending_count']} pending\n"
        if not d:
            answer = "✅ No pending file transfers across any department."
    elif intent == "transfers_by_employee":
        result = tool_transfers_by_employee(db, target_emp, employee_id, is_admin)
        if "error" in result:
            answer = f"🔒 {result['error']}"
        else:
            d = result["data"]
            answer = f"📁 **{len(d)} transfer(s) for {target_emp}:**\n\n"
            for t in d[:10]:
                answer += f"• {t['file_name']} → **{t['status']}** (sent {_fmt_dt(t['created_at'])})\n"
            if not d:
                answer = f"No transfers found for {target_emp}."
    elif intent == "dlp_blocked":
        result = tool_transfer_counts(db, None, date_range)
        v = result["data"]
        answer = f"🛡 **{v.get('dlp_blocked', 0)}** file transfer(s) were blocked by DLP."
    elif intent == "reporting_manager":
        # Try to find the employee name in the question
        name_match = re.search(r"(michael|dwight|jim|pam|angela|oscar|kevin|stanley|ryan|toby)", q, re.IGNORECASE)
        if name_match:
            name = name_match.group(0).capitalize()
            emp_row = db.execute(text("SELECT employee_id FROM comm_users WHERE display_name ILIKE :n LIMIT 1"),
                                 {"n": f"{name}%"}).fetchone()
            target_emp = emp_row[0] if emp_row else employee_id
        result = tool_reporting_manager(db, target_emp)
        if "error" in result:
            answer = f"❓ {result['error']}"
        else:
            d = result["data"]
            if d.get("manager_id"):
                answer = (f"👤 **{d['display_name']}** ({d.get('role', 'N/A')}) reports to "
                          f"**{d['manager_name']}** ({d.get('manager_role', 'N/A')}).")
            else:
                answer = f"👤 **{d['display_name']}** has no reporting manager — they are at the top of the hierarchy."
    elif intent == "org_hierarchy":
        result = tool_org_hierarchy(db)
        d = result["data"]
        answer = f"🏢 **Organizational Hierarchy — {result['count']} employees:**\n\n"
        def fmt_tree(nodes, indent=0):
            lines = []
            for n in nodes:
                prefix = "  " * indent + ("├─ " if indent > 0 else "")
                lines.append(f"{prefix}**{n['display_name']}** ({n.get('role','')}, {n.get('department','')})")
                if n.get("reports"):
                    lines.extend(fmt_tree(n["reports"], indent + 1))
            return lines
        answer += "\n".join(fmt_tree(d)[:30])
    elif intent == "unread_messages":
        result = tool_unread_messages(db, employee_id)
        d = result["data"]
        answer = f"📬 You have **{len(d)} unread message(s)**:\n\n"
        for m in d[:10]:
            answer += f"• From **{m['sender_name']}** in {m.get('conversation_name') or m['conversation_type']}: \"{m['body'][:60]}…\"\n"
        if not d:
            answer = "📭 You have no unread messages."
    elif intent == "messages_from_manager":
        result = tool_messages_from_manager(db, employee_id)
        d = result["data"]
        if result.get("note"):
            answer = f"ℹ️ {result['note']}"
        else:
            answer = f"💬 **{len(d)} message(s) from your manager:**\n\n"
            for m in d[:10]:
                answer += f"• {_fmt_dt(m['created_at'])}: \"{m['body'][:80]}…\"\n"
            if not d:
                answer = "No messages from your manager yet."
    elif intent == "incidents_for_transfer":
        tid = re.search(r"\b(\d+)\b", q)
        transfer_ref = tid.group(1) if tid else "unknown"
        result = tool_incidents_for_transfer(db, transfer_ref, employee_id, is_admin)
        if "error" in result:
            answer = f"❓ {result['error']}"
        else:
            d = result["data"]
            answer = f"🔒 **{len(d)} security incident(s)** associated with transfer {transfer_ref}:\n\n"
            for a in d[:5]:
                answer += f"• {a['event_type']} — severity **{a['severity']}** — {_fmt_dt(a['timestamp'])}\n"
            if not d:
                answer = f"No security incidents found for transfer {transfer_ref}."
    else:
        answer = (
            "👋 I'm **SENTRA**, your secure organizational assistant. I can answer questions like:\n\n"
            "• *How many files were transferred today?*\n"
            "• *Which transfers are awaiting approval?*\n"
            "• *Show transfers by EMP104*\n"
            "• *Who is Michael Scott's reporting manager?*\n"
            "• *Show the org hierarchy*\n"
            "• *How many files were blocked by DLP?*\n"
            "• *Show my unread messages*\n\n"
            "All answers come directly from the database — I never guess or estimate."
        )
        result = {}

    return {
        "answer": answer,
        "data": result.get("data"),
        "query_used": intent,
        "as_of": result.get("as_of", datetime.utcnow().isoformat()),
    }


def _fmt_dt(dt) -> str:
    if dt is None:
        return "—"
    if isinstance(dt, str):
        return dt[:16].replace("T", " ")
    return dt.strftime("%d %b %H:%M")
