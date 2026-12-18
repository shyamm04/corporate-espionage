"""Secure file storage helpers."""
from __future__ import annotations
import hashlib, os, uuid, mimetypes, logging
from pathlib import Path
from fastapi import UploadFile, HTTPException

from modules.communicator.config import UPLOAD_DIR, MAX_FILE_BYTES, ALLOWED_EXTENSIONS

logger = logging.getLogger(__name__)

os.makedirs(UPLOAD_DIR, exist_ok=True)


async def save_upload(file: UploadFile) -> dict:
    """Save uploaded file, verify size/ext, compute SHA-256. Returns metadata dict."""
    ext = Path(file.filename or "").suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(400, f"File type '{ext}' is not allowed.")

    content = await file.read()
    if len(content) > MAX_FILE_BYTES:
        raise HTTPException(413, f"File exceeds maximum size ({len(content)//1024//1024} MB).")

    # SHA-256 checksum
    sha256 = hashlib.sha256(content).hexdigest()

    # Store with UUID filename (never expose original name as path)
    store_name = f"{uuid.uuid4().hex}{ext}"
    store_path = os.path.join(UPLOAD_DIR, store_name)
    with open(store_path, "wb") as f:
        f.write(content)

    mime = file.content_type or mimetypes.guess_type(file.filename or "")[0] or "application/octet-stream"
    logger.info("Saved upload: %s → %s (%d bytes)", file.filename, store_name, len(content))
    return {
        "file_name":    file.filename,
        "file_size":    len(content),
        "mime_type":    mime,
        "sha256":       sha256,
        "storage_path": store_path,
    }


def read_file_bytes(storage_path: str) -> bytes:
    if not os.path.exists(storage_path):
        raise HTTPException(404, "File not found on disk.")
    with open(storage_path, "rb") as f:
        return f.read()
