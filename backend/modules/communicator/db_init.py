"""Idempotent DDL for Sentinel Communicator tables."""
from __future__ import annotations
import logging
from sqlalchemy.orm import Session
from sqlalchemy import text

logger = logging.getLogger(__name__)

_DDL = [
    # Communicator users (extends existing employees)
    """
    CREATE EXTENSION IF NOT EXISTS pgcrypto;
    CREATE TABLE IF NOT EXISTS comm_users (
        employee_id     VARCHAR(32)  PRIMARY KEY,
        display_name    VARCHAR(128) NOT NULL,
        email           VARCHAR(256) UNIQUE,
        department      VARCHAR(128),
        role            VARCHAR(128),
        branch          VARCHAR(128) DEFAULT 'Scranton',
        avatar_initials VARCHAR(4),
        password_hash   VARCHAR(256) NOT NULL,
        is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
        is_admin        BOOLEAN      NOT NULL DEFAULT FALSE,
        reporting_manager_id VARCHAR(32) REFERENCES comm_users(employee_id) ON DELETE SET NULL,
        last_seen       TIMESTAMP,
        created_at      TIMESTAMP    NOT NULL DEFAULT NOW()
    );
    """,

    # Conversations (direct, group, department, announcement)
    """
    CREATE TABLE IF NOT EXISTS comm_conversations (
        id          SERIAL       PRIMARY KEY,
        type        VARCHAR(32)  NOT NULL DEFAULT 'direct',
        name        VARCHAR(256),
        created_by  VARCHAR(32)  REFERENCES comm_users(employee_id) ON DELETE SET NULL,
        created_at  TIMESTAMP    NOT NULL DEFAULT NOW(),
        is_active   BOOLEAN      NOT NULL DEFAULT TRUE
    );
    """,

    # Conversation members
    """
    CREATE TABLE IF NOT EXISTS comm_members (
        id              SERIAL      PRIMARY KEY,
        conversation_id INTEGER     NOT NULL REFERENCES comm_conversations(id) ON DELETE CASCADE,
        employee_id     VARCHAR(32) NOT NULL REFERENCES comm_users(employee_id) ON DELETE CASCADE,
        role            VARCHAR(32) NOT NULL DEFAULT 'member',
        joined_at       TIMESTAMP   NOT NULL DEFAULT NOW(),
        UNIQUE (conversation_id, employee_id)
    );
    """,

    # Messages
    """
    CREATE TABLE IF NOT EXISTS comm_messages (
        id              SERIAL       PRIMARY KEY,
        conversation_id INTEGER      NOT NULL REFERENCES comm_conversations(id) ON DELETE CASCADE,
        sender_id       VARCHAR(32)  NOT NULL REFERENCES comm_users(employee_id) ON DELETE CASCADE,
        body            TEXT         NOT NULL,
        reply_to_id     INTEGER      REFERENCES comm_messages(id) ON DELETE SET NULL,
        edited_at       TIMESTAMP,
        deleted_at      TIMESTAMP,
        created_at      TIMESTAMP    NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_comm_messages_conv ON comm_messages(conversation_id);
    CREATE INDEX IF NOT EXISTS idx_comm_messages_sender ON comm_messages(sender_id);
    """,

    # Read receipts (message_id → set of employee_ids who read it)
    """
    CREATE TABLE IF NOT EXISTS comm_read_receipts (
        message_id  INTEGER      NOT NULL REFERENCES comm_messages(id) ON DELETE CASCADE,
        employee_id VARCHAR(32)  NOT NULL REFERENCES comm_users(employee_id) ON DELETE CASCADE,
        read_at     TIMESTAMP    NOT NULL DEFAULT NOW(),
        PRIMARY KEY (message_id, employee_id)
    );
    """,

    # File transfers
    """
    CREATE TABLE IF NOT EXISTS comm_file_transfers (
        id              SERIAL       PRIMARY KEY,
        transfer_id     UUID         UNIQUE NOT NULL DEFAULT gen_random_uuid(),
        idempotency_key VARCHAR(128) UNIQUE,
        sender_id       VARCHAR(32)  NOT NULL REFERENCES comm_users(employee_id),
        recipient_id    VARCHAR(32)  REFERENCES comm_users(employee_id),
        department      VARCHAR(128),
        file_name       VARCHAR(512) NOT NULL,
        file_size       BIGINT       NOT NULL,
        mime_type       VARCHAR(256),
        sha256          VARCHAR(64)  NOT NULL,
        storage_path    VARCHAR(1024),
        status          VARCHAR(32)  NOT NULL DEFAULT 'UPLOADED'
                        CHECK (status IN (
                          'UPLOADED','QUEUED','SCANNING','PROCESSING',
                          'AWAITING_APPROVAL','APPROVED','TRANSFERRING',
                          'TRANSFERRED','REJECTED','FAILED','CANCELLED'
                        )),
        dlp_result      JSONB        NOT NULL DEFAULT '{}',
        rejection_reason TEXT,
        approved_by     VARCHAR(32)  REFERENCES comm_users(employee_id),
        message_id      INTEGER      REFERENCES comm_messages(id) ON DELETE SET NULL,
        created_at      TIMESTAMP    NOT NULL DEFAULT NOW(),
        updated_at      TIMESTAMP    NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_transfers_sender ON comm_file_transfers(sender_id);
    CREATE INDEX IF NOT EXISTS idx_transfers_status ON comm_file_transfers(status);
    CREATE INDEX IF NOT EXISTS idx_transfers_created ON comm_file_transfers(created_at);
    """,

    # Transfer state history
    """
    CREATE TABLE IF NOT EXISTS comm_transfer_history (
        id          SERIAL      PRIMARY KEY,
        transfer_id INTEGER     NOT NULL REFERENCES comm_file_transfers(id) ON DELETE CASCADE,
        from_status VARCHAR(32),
        to_status   VARCHAR(32) NOT NULL,
        actor_id    VARCHAR(32),
        reason      TEXT,
        created_at  TIMESTAMP   NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_transfer_hist ON comm_transfer_history(transfer_id);
    """,

    # Notifications
    """
    CREATE TABLE IF NOT EXISTS comm_notifications (
        id          SERIAL      PRIMARY KEY,
        employee_id VARCHAR(32) NOT NULL REFERENCES comm_users(employee_id) ON DELETE CASCADE,
        type        VARCHAR(64) NOT NULL,
        payload     JSONB       NOT NULL DEFAULT '{}',
        read_at     TIMESTAMP,
        created_at  TIMESTAMP   NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_notifs_emp ON comm_notifications(employee_id, read_at);
    """,

    # Audit log
    """
    CREATE TABLE IF NOT EXISTS comm_audit_logs (
        id          SERIAL      PRIMARY KEY,
        actor_id    VARCHAR(32),
        action      VARCHAR(128) NOT NULL,
        target_type VARCHAR(64),
        target_id   VARCHAR(128),
        details     JSONB       NOT NULL DEFAULT '{}',
        created_at  TIMESTAMP   NOT NULL DEFAULT NOW()
    );
    """,

    # SENTRA chat sessions
    """
    CREATE TABLE IF NOT EXISTS comm_sentra_sessions (
        id          SERIAL      PRIMARY KEY,
        employee_id VARCHAR(32) NOT NULL REFERENCES comm_users(employee_id) ON DELETE CASCADE,
        session_id  VARCHAR(64) UNIQUE NOT NULL,
        created_at  TIMESTAMP   NOT NULL DEFAULT NOW()
    );
    """,

    # SENTRA messages
    """
    CREATE TABLE IF NOT EXISTS comm_sentra_messages (
        id          SERIAL      PRIMARY KEY,
        session_id  VARCHAR(64) NOT NULL REFERENCES comm_sentra_sessions(session_id) ON DELETE CASCADE,
        role        VARCHAR(16) NOT NULL DEFAULT 'user',
        content     TEXT        NOT NULL,
        created_at  TIMESTAMP   NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sentra_sess ON comm_sentra_messages(session_id);
    """,
]


def init_communicator_tables(db: Session) -> None:
    for ddl in _DDL:
        db.execute(text(ddl))
    db.commit()
    logger.info("Communicator tables initialised (idempotent)")
