"""Standalone runner for Member 2's email-threat module.

Run from this directory with ``python member2_standalone.py``. The shared
SentinelX application remains available through ``main.py``.
"""
from contextlib import asynccontextmanager
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

LOCAL_DATABASE = Path(__file__).resolve().parent / "sentinelx_email_alerts.db"
if not os.getenv("SENTINELX_LOCAL_DB_URL") and not os.getenv("DATABASE_URL"):
    os.environ["SENTINELX_LOCAL_DB_URL"] = f"sqlite:///{LOCAL_DATABASE}"

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from modules.email_threat.api import router
from modules.email_threat.router import router as shared_email_router
from modules.email_threat.model import load


@asynccontextmanager
async def lifespan(_: FastAPI):
    load()
    yield


app = FastAPI(title="SentinelX - Email Threat Detection (Member 2)", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)
app.include_router(shared_email_router)
UI = Path(__file__).parent / "modules" / "email_threat" / "static" / "index.html"


@app.get("/")
def index():
    return FileResponse(UI)


if __name__ == "__main__":
    uvicorn.run(
        "member2_standalone:app",
        host=os.getenv("SENTINELX_HOST", "127.0.0.1"),
        port=int(os.getenv("SENTINELX_PORT", "8000")),
        reload=False,
    )
