"""
SentinelX — shared FastAPI application.

Each module registers its own APIRouter here.
Runs on port 8000.

Start:
    uvicorn main:app --reload --port 8000
"""

from __future__ import annotations

import logging
import sys
import os

# Ensure the backend directory is on the Python path so that
# `from modules.ueba import ...` resolves correctly regardless
# of the working directory.
sys.path.insert(0, os.path.dirname(__file__))

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from modules.dlp.router import router as dlp_router
from modules.email_threat.router import router as email_router
from modules.network_ids.routes import router as network_router
from modules.ueba.router import router as ueba_router
from modules.ueba.config import FRONTEND_ORIGIN

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialise UEBA tables and synthetic data on startup."""
    from db import SessionLocal
    from modules.ueba.service import initialise

    db = SessionLocal()
    try:
        initialise(db)
    except Exception as exc:
        logger.error("UEBA initialisation failed: %s", exc)
    finally:
        db.close()
    yield


app = FastAPI(
    title="SentinelX Security Platform",
    description=(
        "Four-module security platform: DLP · Email Threat · Network IDS · UEBA.\n\n"
        "**⚠ All data is synthetic.** This prototype does not monitor real employees."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# CORS — allow the React dashboard on port 3000
# ---------------------------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_ORIGIN, "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

app.include_router(dlp_router)
app.include_router(email_router)
app.include_router(network_router)
app.include_router(ueba_router)


@app.get("/health")
def health():
    return {"status": "ok", "service": "SentinelX"}


@app.get("/", tags=["Root"])
def root():
    return {
        "platform": "SentinelX",
        "modules": ["dlp", "email_threat", "network_ids", "ueba"],
        "docs": "/docs",
        "notice": "Synthetic data only — prototype does not monitor real employees.",
    }