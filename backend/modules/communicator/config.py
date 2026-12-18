"""Sentinel Communicator configuration."""
from __future__ import annotations
import os, secrets

SECRET_KEY: str = os.getenv("COMM_SECRET_KEY", secrets.token_hex(32))
ALGORITHM: str  = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 8   # 8 hours

# File storage
UPLOAD_DIR: str = os.getenv(
    "COMM_UPLOAD_DIR",
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "uploads"),
)

MAX_FILE_SIZE_MB: int = int(os.getenv("COMM_MAX_FILE_MB", "25"))
MAX_FILE_BYTES: int = MAX_FILE_SIZE_MB * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt",
    ".txt", ".csv", ".png", ".jpg", ".jpeg", ".gif", ".zip",
}

# Dunder Mifflin demo org
ORG_NAME = "Dunder Mifflin Paper Company"
BRANCH_NAME = "Scranton"
