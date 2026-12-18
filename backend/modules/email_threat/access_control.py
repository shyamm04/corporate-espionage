"""Local account, approval, and session storage for employee-directory access."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Dict

from fastapi import HTTPException, Request, Response

ACCESS_DB = Path(os.getenv(
    "SENTINELX_ACCESS_DB_PATH",
    str(Path(__file__).resolve().parents[2] / "employee_access.db"),
))
SESSION_COOKIE = "sentinelx_employee_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_ITERATIONS = 310_000


def _connect() -> sqlite3.Connection:
    ACCESS_DB.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(ACCESS_DB, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS access_users (
            username TEXT PRIMARY KEY COLLATE NOCASE,
            password_salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('pending', 'user', 'manager')),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS access_sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL REFERENCES access_users(username) ON DELETE CASCADE,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_access_sessions_expires
            ON access_sessions(expires_at);
        """
    )
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        os.chmod(ACCESS_DB, 0o600)
    except OSError:
        pass
    return connection


@contextmanager
def _database():
    connection = _connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                               PASSWORD_ITERATIONS, dklen=32)


def _ensure_manager(connection: sqlite3.Connection) -> None:
    username = os.getenv("SENTINELX_EMPLOYEE_LOOKUP_USERNAME", "").strip()
    password = os.getenv("SENTINELX_EMPLOYEE_LOOKUP_PASSWORD", "")
    if not username or len(password) < 16:
        raise HTTPException(status_code=503, detail="Manager account is not configured.")
    # Enforce one manager even when the configured manager username changes.
    connection.execute(
        "UPDATE access_users SET role = 'pending' WHERE role = 'manager' AND username <> ?",
        (username,),
    )
    connection.execute(
        "DELETE FROM access_sessions WHERE username IN "
        "(SELECT username FROM access_users WHERE role = 'pending')"
    )
    existing = connection.execute(
        "SELECT password_salt, password_hash, role FROM access_users WHERE username = ?",
        (username,),
    ).fetchone()
    if existing is None:
        salt = secrets.token_bytes(16)
        connection.execute(
            "INSERT INTO access_users "
            "(username, password_salt, password_hash, role, created_at) "
            "VALUES (?, ?, ?, 'manager', ?)",
            (username, salt, _password_hash(password, salt), datetime.now(timezone.utc).isoformat()),
        )
    elif (existing["role"] != "manager"
          or not hmac.compare_digest(_password_hash(password, existing["password_salt"]),
                                     existing["password_hash"])):
        salt = secrets.token_bytes(16)
        connection.execute(
            "UPDATE access_users SET password_salt = ?, password_hash = ?, role = 'manager' "
            "WHERE username = ?",
            (salt, _password_hash(password, salt), username),
        )
        connection.execute("DELETE FROM access_sessions WHERE username = ?", (username,))
    connection.commit()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def register(username: str, password: str) -> Dict[str, str]:
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        raise HTTPException(status_code=422, detail="Username must be 3–64 letters, numbers, dots, underscores, or hyphens.")
    if len(password) < 12 or len(password) > 256:
        raise HTTPException(status_code=422, detail="Password must be 12–256 characters.")
    with _database() as connection:
        _ensure_manager(connection)
        salt = secrets.token_bytes(16)
        try:
            connection.execute(
                "INSERT INTO access_users "
                "(username, password_salt, password_hash, role, created_at) "
                "VALUES (?, ?, ?, 'pending', ?)",
                (username, salt, _password_hash(password, salt), datetime.now(timezone.utc).isoformat()),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="That username is already registered.")
    return {"username": username, "status": "pending_approval",
            "message": "Registration received. A manager must approve the account before employee details are available."}


def login(username: str, password: str, response: Response, *, secure_cookie: bool) -> Dict[str, str]:
    with _database() as connection:
        _ensure_manager(connection)
        row = connection.execute(
            "SELECT username, password_salt, password_hash, role FROM access_users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
        if row is None or not hmac.compare_digest(_password_hash(password, row["password_salt"]), row["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        if row["role"] == "pending":
            raise HTTPException(status_code=403, detail="Account is awaiting manager approval.")
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=SESSION_TTL_SECONDS)
        connection.execute("DELETE FROM access_sessions WHERE expires_at <= ?",
                           (datetime.now(timezone.utc).isoformat(),))
        connection.execute("INSERT INTO access_sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
                           (_token_hash(token), row["username"], expires_at.isoformat()))
        connection.commit()
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_TTL_SECONDS,
                        httponly=True, secure=secure_cookie, samesite="strict", path="/")
    return {"username": row["username"], "role": row["role"]}


def current_account(request: Request) -> Dict[str, str]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Please log in to continue.")
    with _database() as connection:
        row = connection.execute(
            "SELECT users.username, users.role FROM access_sessions AS sessions "
            "JOIN access_users AS users ON users.username = sessions.username "
            "WHERE sessions.token_hash = ? AND sessions.expires_at > ?",
            (_token_hash(token), datetime.now(timezone.utc).isoformat()),
        ).fetchone()
    if row is None or row["role"] == "pending":
        raise HTTPException(status_code=401, detail="Session expired or access was revoked. Please log in again.")
    return {"username": row["username"], "role": row["role"]}


def logout(request: Request, response: Response) -> None:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        with _database() as connection:
            connection.execute("DELETE FROM access_sessions WHERE token_hash = ?", (_token_hash(token),))
            connection.commit()
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")


def list_pending_users() -> list[Dict[str, str]]:
    with _database() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT username, created_at FROM access_users WHERE role = 'pending' ORDER BY created_at"
        ).fetchall()]


def approve_user(username: str) -> None:
    with _database() as connection:
        result = connection.execute(
            "UPDATE access_users SET role = 'user' WHERE username = ? AND role = 'pending'",
            (username,),
        )
        if result.rowcount != 1:
            raise HTTPException(status_code=404, detail="No pending account found.")
        connection.commit()


def deny_user(username: str) -> None:
    with _database() as connection:
        result = connection.execute(
            "DELETE FROM access_users WHERE username = ? AND role = 'pending'",
            (username,),
        )
        if result.rowcount != 1:
            raise HTTPException(status_code=404, detail="No pending account found.")
        connection.commit()


def require_manager(account: Dict[str, str]) -> Dict[str, str]:
    if account["role"] != "manager":
        raise HTTPException(status_code=403, detail="Manager access is required.")
    return account
