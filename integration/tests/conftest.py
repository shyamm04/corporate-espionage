"""
Pytest configuration for integration tests.
Sets up sys.path and DB credentials before any imports.
"""
from __future__ import annotations
import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VISHNU_BACKEND = os.path.join(_REPO_ROOT, "Vishnu", "corporate-espionage", "backend")
MEMBER4_BACKEND = os.path.join(_REPO_ROOT, "Member 4", "backend")

for _p in (VISHNU_BACKEND, MEMBER4_BACKEND):
    if _p not in sys.path:
        sys.path.insert(0, _p)

os.environ.setdefault("DB_USER", "sentinelx_user")
os.environ.setdefault("DB_PASSWORD", "sentinelx_pass")
os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_PORT", "5432")
os.environ.setdefault("DB_NAME", "sentinelx_db")
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db",
)

import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy import text

@pytest.fixture(scope="session")
def app():
    """Return the combined FastAPI app."""
    # Import after path/env setup
    import integration.main as m
    return m.app


@pytest.fixture(scope="session")
async def client(app):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as ac:
        yield ac


@pytest.fixture(scope="session")
def ueba_db():
    """Return a live UEBA DB session (member4 db.py)."""
    from db import SessionLocal
    db = SessionLocal()
    yield db
    db.close()


@pytest.fixture(scope="session")
def vishnu_db():
    """Return a live Vishnu/DLP DB session."""
    from database import SessionLocal as VSL
    db = VSL()
    yield db
    db.close()
