"""Sentinel Communicator — FastAPI router."""
from __future__ import annotations
import json, logging, uuid
from typing import Optional
from fastapi import (APIRouter, Depends, HTTPException, UploadFile, File,
                     Form, Query, WebSocket, WebSocketDisconnect, BackgroundTasks)
from fastapi.responses import Response
from sqlalchemy.orm import Session

from db import get_db
from modules.communicator import repository as repo
from modules.communicator.auth import get_current_user, create_access_token, verify_password
from modules.communicator import sentra, dlp_bridge
from modules.communicator.file_storage import save_upload, read_file_bytes
from modules.communicator.ws_manager import manager as ws_manager
from modules.communicator.schemas import (
    LoginRequest, TokenResponse,
    CreateConversationRequest, SendMessageRequest,
    ApproveRequest, RejectRequest,
    SentraAskRequest,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/comm", tags=["Sentinel Communicator"])


# ═══════════════════════════════════════════
# AUTH
# ═══════════════════════════════════════════

@router.post("/auth/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    user = repo.get_user(db, body.employee_id)
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(401, "Invalid employee ID or password")
    if not user["is_active"]:
        raise HTTPException(403, "Account is inactive")
    token = create_access_token(user["employee_id"])
    repo.update_last_seen(db, user["employee_id"])
    repo.audit(db, user["employee_id"], "login", "user", user["employee_id"])
    return TokenResponse(
        access_token=token, employee_id=user["employee_id"],
        display_name=user["display_name"], is_admin=user["is_admin"],
    )


@router.get("/auth/me")
def me(user: dict = Depends(get_current_user)):
    return {k: v for k, v in user.items() if k != "password_hash"}


# ═══════════════════════════════════════════
# ORGANIZATION
# ═══════════════════════════════════════════

@router.get("/org/employees")
def list_employees(
    search: Optional[str] = Query(None),
    department: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user),
):
    users = repo.get_all_users(db)
    if search:
        s = search.lower()
        users = [u for u in users if s in u["display_name"].lower() or s in (u.get("email") or "").lower()]
    if department:
        users = [u for u in users if (u.get("department") or "").lower() == department.lower()]
    return [{k: v for k, v in u.items() if k != "password_hash"} for u in users]


@router.get("/org/hierarchy")
def org_hierarchy(db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    return sentra.tool_org_hierarchy(db)


@router.get("/org/employees/{employee_id}")
def employee_detail(employee_id: str, db: Session = Depends(get_db),
                    user: dict = Depends(get_current_user)):
    u = repo.get_user(db, employee_id)
    if not u:
        raise HTTPException(404, "Employee not found")
    return {k: v for k, v in u.items() if k != "password_hash"}


# ═══════════════════════════════════════════
# CONVERSATIONS
# ═══════════════════════════════════════════

@router.get("/conversations")
def list_conversations(db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    return repo.get_conversations_for_user(db, user["employee_id"])


@router.post("/conversations", status_code=201)
def create_conversation(body: CreateConversationRequest, db: Session = Depends(get_db),
                        user: dict = Depends(get_current_user)):
    # For direct messages, check if one already exists
    if body.type == "direct" and len(body.member_ids) == 1:
        existing = repo.find_direct_conversation(db, user["employee_id"], body.member_ids[0])
        if existing:
            return {"id": existing, "existing": True}
    cid = repo.create_conversation(db, body.type, body.name, user["employee_id"], body.member_ids)
    repo.audit(db, user["employee_id"], "create_conversation", "conversation", str(cid))
    return {"id": cid, "existing": False}


@router.get("/conversations/{conv_id}/messages")
def get_messages(conv_id: int, limit: int = Query(50, le=200), offset: int = Query(0),
                 db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    if not repo.is_conversation_member(db, conv_id, user["employee_id"]):
        raise HTTPException(403, "Not a member of this conversation")
    msgs = repo.get_messages(db, conv_id, limit=limit, offset=offset)
    # Mark all as read
    unread_ids = [m["id"] for m in msgs if user["employee_id"] not in m.get("read_by", [])]
    if unread_ids:
        repo.mark_read(db, unread_ids, user["employee_id"])
    return msgs


@router.post("/conversations/{conv_id}/messages", status_code=201)
async def send_message(conv_id: int, body: SendMessageRequest,
                       db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    if not repo.is_conversation_member(db, conv_id, user["employee_id"]):
        raise HTTPException(403, "Not a member of this conversation")
    if not body.body.strip():
        raise HTTPException(400, "Message body cannot be empty")
    result = repo.insert_message(db, conv_id, user["employee_id"],
                                 body.body, body.reply_to_id, body.transfer_id)
    # Push real-time event to all members
    members = repo.get_conversation_members(db, conv_id)
    payload = {
        "event": "new_message",
        "conversation_id": conv_id,
        "message": {
            "id": result["id"],
            "conversation_id": conv_id,
            "sender_id": user["employee_id"],
            "sender_name": user["display_name"],
            "sender_initials": user.get("avatar_initials", "?"),
            "body": body.body,
            "created_at": result["created_at"].isoformat(),
        }
    }
    await ws_manager.broadcast_to_members([m["employee_id"] for m in members], payload)
    return {"id": result["id"], "created_at": result["created_at"].isoformat()}


# ═══════════════════════════════════════════
# FILE TRANSFERS
# ═══════════════════════════════════════════

@router.post("/transfers", status_code=201)
async def upload_transfer(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    recipient_id: Optional[str] = Form(None),
    department: Optional[str] = Form(None),
    idempotency_key: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user),
):
    # Idempotency check
    if idempotency_key:
        from sqlalchemy import text
        existing = db.execute(
            text("SELECT id FROM comm_file_transfers WHERE idempotency_key=:k"),
            {"k": idempotency_key}
        ).fetchone()
        if existing:
            return {"id": existing[0], "duplicate": True}

    file_meta = await save_upload(file)

    # DLP scan
    dlp_result = dlp_bridge.scan_file(
        file_meta["file_name"], file_meta["file_size"],
        file_meta["mime_type"], user["employee_id"],
        destination=recipient_id or department or "internal"
    )

    transfer = repo.create_transfer(db, {
        **file_meta,
        "sender_id": user["employee_id"],
        "recipient_id": recipient_id,
        "department": department,
        "dlp_result": dlp_result,
        "idempotency_key": idempotency_key or str(uuid.uuid4()),
    })

    tid = transfer["id"]

    # Determine initial state from DLP
    if dlp_bridge.should_reject(dlp_result):
        repo.transition_transfer(db, tid, "QUEUED", user["employee_id"], "DLP scan triggered")
        repo.transition_transfer(db, tid, "SCANNING", user["employee_id"])
        repo.transition_transfer(db, tid, "REJECTED", user["employee_id"],
                                 f"DLP blocked: {dlp_result.get('event_type', 'policy violation')}",
                                 {"rejection_reason": f"DLP: {dlp_result.get('event_type')}"})
        repo.create_notification(db, user["employee_id"], "transfer_rejected",
                                 {"transfer_id": tid, "file_name": file_meta["file_name"],
                                  "reason": "DLP policy violation"})
    elif dlp_bridge.requires_approval(dlp_result):
        repo.transition_transfer(db, tid, "QUEUED", user["employee_id"])
        repo.transition_transfer(db, tid, "SCANNING", user["employee_id"])
        repo.transition_transfer(db, tid, "PROCESSING", user["employee_id"])
        repo.transition_transfer(db, tid, "AWAITING_APPROVAL", user["employee_id"],
                                 "Medium severity DLP flag — requires manager approval")
        if recipient_id:
            repo.create_notification(db, recipient_id, "approval_required",
                                     {"transfer_id": tid, "file_name": file_meta["file_name"],
                                      "sender": user["display_name"]})
    else:
        # Clean — process automatically
        background_tasks.add_task(_auto_complete_transfer, tid, user["employee_id"],
                                  recipient_id, file_meta["file_name"])

    repo.audit(db, user["employee_id"], "upload_file", "transfer", str(tid),
               {"file_name": file_meta["file_name"], "dlp_status": dlp_result["status"]})
    return repo.get_transfer(db, tid)


async def _auto_complete_transfer(transfer_id: int, sender_id: str,
                                  recipient_id: Optional[str], file_name: str):
    """Background task: advance clean transfers through to TRANSFERRED."""
    from db import SessionLocal
    db = SessionLocal()
    try:
        repo.transition_transfer(db, transfer_id, "QUEUED",       sender_id)
        repo.transition_transfer(db, transfer_id, "SCANNING",     sender_id)
        repo.transition_transfer(db, transfer_id, "PROCESSING",   sender_id)
        repo.transition_transfer(db, transfer_id, "APPROVED",     sender_id, "Auto-approved: clean DLP scan")
        repo.transition_transfer(db, transfer_id, "TRANSFERRING", sender_id)
        repo.transition_transfer(db, transfer_id, "TRANSFERRED",  sender_id, "Delivery confirmed")
        if recipient_id:
            repo.create_notification(db, recipient_id, "file_received",
                                     {"transfer_id": transfer_id, "file_name": file_name,
                                      "sender": sender_id})
    except Exception as exc:
        logger.warning("Auto-complete failed for transfer %d: %s", transfer_id, exc)
        try:
            repo.transition_transfer(db, transfer_id, "FAILED", sender_id, str(exc))
        except Exception:
            pass
    finally:
        db.close()


@router.get("/transfers")
def list_transfers(
    status: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user),
):
    filters: dict = {}
    if not user.get("is_admin"):
        filters["sender_id"] = user["employee_id"]
    if status:
        filters["status"] = status
    return repo.list_transfers(db, filters)


@router.get("/transfers/stats")
def transfer_stats(db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    scope = None if user.get("is_admin") else user["employee_id"]
    stats = repo.get_transfer_stats(db, scope)
    return {**stats, "as_of": __import__("datetime").datetime.utcnow().isoformat()}


@router.get("/transfers/{transfer_id}")
def get_transfer(transfer_id: int, db: Session = Depends(get_db),
                 user: dict = Depends(get_current_user)):
    t = repo.get_transfer(db, transfer_id)
    if not t:
        raise HTTPException(404, "Transfer not found")
    if not user["is_admin"] and t["sender_id"] != user["employee_id"] \
            and t.get("recipient_id") != user["employee_id"]:
        raise HTTPException(403, "Access denied")
    repo.audit(db, user["employee_id"], "view_transfer", "transfer", str(transfer_id))
    return t


@router.patch("/transfers/{transfer_id}/approve")
def approve_transfer(transfer_id: int, body: ApproveRequest,
                     db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    t = repo.get_transfer(db, transfer_id)
    if not t:
        raise HTTPException(404, "Transfer not found")
    if t["status"] != "AWAITING_APPROVAL":
        raise HTTPException(400, f"Transfer is not awaiting approval (current: {t['status']})")
    # Check approver is manager of sender
    sender = repo.get_user(db, t["sender_id"])
    if not user["is_admin"] and (not sender or sender.get("reporting_manager_id") != user["employee_id"]):
        raise HTTPException(403, "Only the sender's reporting manager or an admin can approve")

    repo.transition_transfer(db, transfer_id, "APPROVED", user["employee_id"],
                             body.note or "Manager approved",
                             {"approved_by": user["employee_id"]})
    # auto-complete the delivery
    from fastapi import BackgroundTasks
    import asyncio
    asyncio.create_task(_auto_complete_transfer(
        transfer_id, t["sender_id"], t.get("recipient_id"), t["file_name"]
    )) if False else None   # skip — do synchronously for reliability
    repo.transition_transfer(db, transfer_id, "TRANSFERRING", user["employee_id"])
    repo.transition_transfer(db, transfer_id, "TRANSFERRED",  user["employee_id"], "Delivery confirmed")
    repo.audit(db, user["employee_id"], "approve_transfer", "transfer", str(transfer_id))
    return repo.get_transfer(db, transfer_id)


@router.patch("/transfers/{transfer_id}/reject")
def reject_transfer(transfer_id: int, body: RejectRequest,
                    db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    t = repo.get_transfer(db, transfer_id)
    if not t:
        raise HTTPException(404, "Transfer not found")
    if t["status"] not in ("AWAITING_APPROVAL", "SCANNING", "PROCESSING"):
        raise HTTPException(400, f"Cannot reject from status: {t['status']}")
    sender = repo.get_user(db, t["sender_id"])
    if not user["is_admin"] and (not sender or sender.get("reporting_manager_id") != user["employee_id"]):
        raise HTTPException(403, "Only the sender's manager or an admin can reject")

    repo.transition_transfer(db, transfer_id, "REJECTED", user["employee_id"], body.reason,
                             {"rejection_reason": body.reason})
    repo.create_notification(db, t["sender_id"], "transfer_rejected",
                             {"transfer_id": transfer_id, "file_name": t["file_name"],
                              "reason": body.reason})
    repo.audit(db, user["employee_id"], "reject_transfer", "transfer", str(transfer_id),
               {"reason": body.reason})
    return repo.get_transfer(db, transfer_id)


@router.get("/transfers/{transfer_id}/download")
def download_transfer(transfer_id: int, db: Session = Depends(get_db),
                      user: dict = Depends(get_current_user)):
    t = repo.get_transfer(db, transfer_id)
    if not t:
        raise HTTPException(404, "Transfer not found")
    # Only sender, recipient or admin can download
    if not user["is_admin"] and t["sender_id"] != user["employee_id"] \
            and t.get("recipient_id") != user["employee_id"]:
        raise HTTPException(403, "Access denied")
    # Rejected files are never downloadable by recipient
    if t["status"] == "REJECTED" and t.get("recipient_id") == user["employee_id"] \
            and not user["is_admin"]:
        raise HTTPException(403, "This file was rejected and cannot be downloaded")
    if not t.get("storage_path"):
        raise HTTPException(404, "File storage path not set")

    content = read_file_bytes(t["storage_path"])
    repo.audit(db, user["employee_id"], "download_file", "transfer", str(transfer_id))
    return Response(
        content=content,
        media_type=t.get("mime_type") or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{t["file_name"]}"'},
    )


# ═══════════════════════════════════════════
# NOTIFICATIONS
# ═══════════════════════════════════════════

@router.get("/notifications")
def get_notifications(unread_only: bool = Query(True),
                      db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    return repo.get_notifications(db, user["employee_id"], unread_only)


@router.patch("/notifications/{notif_id}/read")
def mark_notification_read(notif_id: int, db: Session = Depends(get_db),
                            user: dict = Depends(get_current_user)):
    repo.mark_notification_read(db, notif_id, user["employee_id"])
    return {"ok": True}


# ═══════════════════════════════════════════
# SENTRA CHATBOT
# ═══════════════════════════════════════════

@router.post("/sentra/ask")
def sentra_ask(body: SentraAskRequest, db: Session = Depends(get_db),
               user: dict = Depends(get_current_user)):
    if not body.question.strip():
        raise HTTPException(400, "Question cannot be empty")

    session_id = repo.get_or_create_sentra_session(db, user["employee_id"], body.session_id)
    repo.add_sentra_message(db, session_id, "user", body.question)

    result = sentra.dispatch(db, body.question, user)

    repo.add_sentra_message(db, session_id, "assistant", result["answer"])
    repo.audit(db, user["employee_id"], "sentra_query", "sentra", session_id,
               {"question": body.question[:200], "intent": result.get("query_used")})

    return {
        "session_id": session_id,
        "answer": result["answer"],
        "data": result.get("data"),
        "query_used": result.get("query_used"),
        "as_of": result.get("as_of"),
    }


@router.get("/sentra/history")
def sentra_history(session_id: str = Query(...), db: Session = Depends(get_db),
                   user: dict = Depends(get_current_user)):
    # Verify session belongs to user
    from sqlalchemy import text
    row = db.execute(
        text("SELECT employee_id FROM comm_sentra_sessions WHERE session_id=:sid"),
        {"sid": session_id}
    ).fetchone()
    if not row or (row[0] != user["employee_id"] and not user.get("is_admin")):
        raise HTTPException(403, "Access denied")
    return repo.get_sentra_history(db, session_id)


# ═══════════════════════════════════════════
# WEBSOCKET
# ═══════════════════════════════════════════

@router.websocket("/ws/{employee_id}")
async def websocket_endpoint(websocket: WebSocket, employee_id: str,
                              token: str = Query(...)):
    # Validate token
    try:
        from modules.communicator.auth import decode_token
        payload = decode_token(token)
        if payload.get("sub") != employee_id:
            await websocket.close(code=4001)
            return
    except Exception:
        await websocket.close(code=4001)
        return

    await ws_manager.connect(employee_id, websocket)
    try:
        await websocket.send_text(json.dumps({"event": "connected", "employee_id": employee_id}))
        while True:
            data = await websocket.receive_text()
            msg = json.loads(data)
            if msg.get("event") == "ping":
                await websocket.send_text(json.dumps({"event": "pong"}))
            elif msg.get("event") == "typing":
                # Broadcast typing indicator to conversation members
                conv_id = msg.get("conversation_id")
                if conv_id:
                    from db import SessionLocal
                    db2 = SessionLocal()
                    try:
                        members = repo.get_conversation_members(db2, int(conv_id))
                        await ws_manager.broadcast_to_members(
                            [m["employee_id"] for m in members if m["employee_id"] != employee_id],
                            {"event": "typing", "conversation_id": conv_id, "employee_id": employee_id}
                        )
                    finally:
                        db2.close()
    except WebSocketDisconnect:
        ws_manager.disconnect(employee_id, websocket)
        logger.info("WS disconnected: %s", employee_id)
