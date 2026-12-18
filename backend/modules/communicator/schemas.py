"""Pydantic schemas for Sentinel Communicator."""
from __future__ import annotations
from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, EmailStr, Field


# ── Auth ──

class LoginRequest(BaseModel):
    employee_id: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    employee_id: str
    display_name: str
    is_admin: bool


# ── Users ──

class UserPublic(BaseModel):
    employee_id: str
    display_name: str
    email: Optional[str] = None
    department: Optional[str] = None
    role: Optional[str] = None
    branch: Optional[str] = None
    avatar_initials: Optional[str] = None
    is_active: bool
    reporting_manager_id: Optional[str] = None
    last_seen: Optional[datetime] = None


class UserCreate(BaseModel):
    employee_id: str
    display_name: str
    email: Optional[str] = None
    department: Optional[str] = None
    role: Optional[str] = None
    branch: Optional[str] = "Scranton"
    password: str
    is_admin: bool = False
    reporting_manager_id: Optional[str] = None


# ── Conversations ──

class ConversationOut(BaseModel):
    id: int
    type: str
    name: Optional[str]
    created_at: datetime
    unread_count: int = 0
    last_message: Optional[str] = None
    last_message_at: Optional[datetime] = None
    members: list[UserPublic] = []


class CreateConversationRequest(BaseModel):
    type: str = "direct"              # direct | group | department | announcement
    name: Optional[str] = None
    member_ids: list[str] = Field(default_factory=list)


# ── Messages ──

class MessageOut(BaseModel):
    id: int
    conversation_id: int
    sender_id: str
    sender_name: str
    sender_initials: str
    body: str
    reply_to_id: Optional[int] = None
    edited_at: Optional[datetime] = None
    deleted_at: Optional[datetime] = None
    created_at: datetime
    read_by: list[str] = []
    transfer: Optional[dict] = None     # attached file transfer summary


class SendMessageRequest(BaseModel):
    body: str
    reply_to_id: Optional[int] = None
    transfer_id: Optional[int] = None   # attach a file transfer


# ── File transfers ──

class TransferOut(BaseModel):
    id: int
    transfer_id: str
    sender_id: str
    sender_name: Optional[str] = None
    recipient_id: Optional[str] = None
    recipient_name: Optional[str] = None
    department: Optional[str] = None
    file_name: str
    file_size: int
    mime_type: Optional[str] = None
    sha256: str
    status: str
    dlp_result: dict
    rejection_reason: Optional[str] = None
    approved_by: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    history: list[dict] = []


class ApproveRequest(BaseModel):
    note: Optional[str] = None


class RejectRequest(BaseModel):
    reason: str


class TransferStatsOut(BaseModel):
    total: int
    transferred: int
    rejected: int
    processing: int
    failed: int
    cancelled: int
    awaiting_approval: int
    as_of: str
    filters: dict


# ── SENTRA ──

class SentraAskRequest(BaseModel):
    question: str
    session_id: Optional[str] = None


class SentraMessage(BaseModel):
    role: str                    # user | assistant
    content: str
    created_at: Optional[datetime] = None


class SentraResponse(BaseModel):
    session_id: str
    answer: str
    data: Optional[Any] = None
    query_used: Optional[str] = None
    as_of: Optional[str] = None


# ── Notifications ──

class NotificationOut(BaseModel):
    id: int
    type: str
    payload: dict
    read_at: Optional[datetime]
    created_at: datetime


# ── Org ──

class OrgNodeOut(BaseModel):
    employee_id: str
    display_name: str
    role: Optional[str]
    department: Optional[str]
    reporting_manager_id: Optional[str]
    reports: list["OrgNodeOut"] = []

OrgNodeOut.model_rebuild()
