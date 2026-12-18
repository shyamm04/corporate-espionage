"""Optional standalone SQLite persistence for the email-threat demo.

The shared application should provide its own ``get_db`` and
``SecurityAlert`` model. This module is used only by the standalone runner.
"""
import os
from datetime import datetime, timezone
from enum import Enum
from typing import Generator

from sqlalchemy import DateTime, Enum as SqlEnum, Float, Integer, JSON, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EventType(str, Enum):
    PHISHING_DETECTED = "phishing_detected"
    SUSPICIOUS_URL = "suspicious_url"
    SENDER_IMPERSONATION = "sender_impersonation"
    MALICIOUS_ATTACHMENT = "malicious_attachment"
    SPAM = "spam"


class Status(str, Enum):
    OPEN = "open"
    UNDER_INVESTIGATION = "under_investigation"
    RESOLVED = "resolved"


def _enum_values(enum_class):
    return [member.value for member in enum_class]


class Base(DeclarativeBase):
    pass


class SecurityAlert(Base):
    """Standalone equivalent of the shared ``security_alerts`` row."""

    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    employee_id: Mapped[str] = mapped_column(String(100), nullable=False, default="unknown")
    module: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    event_type: Mapped[EventType] = mapped_column(
        SqlEnum(EventType, values_callable=_enum_values, native_enum=False), nullable=False
    )
    severity: Mapped[Severity] = mapped_column(
        SqlEnum(Severity, values_callable=_enum_values, native_enum=False), nullable=False, index=True
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc), index=True
    )
    status: Mapped[Status] = mapped_column(
        SqlEnum(Status, values_callable=_enum_values, native_enum=False), nullable=False, index=True
    )
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


_engine = None
_Session = None


def _session_factory():
    global _engine, _Session
    if _Session is None:
        database_url = (os.getenv("DATABASE_URL") or
                        os.getenv("SENTINELX_LOCAL_DB_URL", "sqlite:///./sentinelx_email_alerts.db"))
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        _engine = create_engine(database_url, connect_args=connect_args, future=True)
        # SQLite is an isolated demo fallback. For DATABASE_URL (typically the
        # team's PostgreSQL), the shared security_alerts table must already exist;
        # the email module never creates or migrates shared schema.
        if database_url.startswith("sqlite"):
            Base.metadata.create_all(_engine)
        _Session = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _Session


def get_db() -> Generator:
    """Yield a session and ensure standalone alert tables exist."""
    session = _session_factory()()
    try:
        yield session
    finally:
        session.close()
