"""JWT auth helpers for Sentinel Communicator."""
from __future__ import annotations
from datetime import datetime, timedelta
from typing import Optional
import hashlib

from jose import JWTError, jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from sqlalchemy import text

from db import get_db
from modules.communicator.config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES

bearer_scheme = HTTPBearer(auto_error=False)


# ── Password helpers (simple SHA-256; bcrypt not available without C extension) ──

def hash_password(plain: str) -> str:
    return hashlib.sha256(plain.encode()).hexdigest()


def verify_password(plain: str, hashed: str) -> bool:
    return hash_password(plain) == hashed


# ── Token helpers ──

def create_access_token(employee_id: str, extra: dict | None = None) -> str:
    data = {"sub": employee_id, "iat": datetime.utcnow()}
    if extra:
        data.update(extra)
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data["exp"] = expire
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        )


# ── FastAPI dependency ──

def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> dict:
    if not credentials:
        raise HTTPException(status_code=401, detail="Authentication required")
    payload = decode_token(credentials.credentials)
    employee_id = payload.get("sub")
    row = db.execute(
        text("SELECT * FROM comm_users WHERE employee_id = :eid AND is_active = TRUE"),
        {"eid": employee_id},
    ).mappings().fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="User not found or inactive")
    return dict(row)


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Admin access required")
    return user
