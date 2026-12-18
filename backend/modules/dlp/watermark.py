"""
Canary Watermarking — invisible zero-width character steganography.

Encoding scheme:
  Each bit of the payload is encoded as one of two zero-width chars:
    '0' → U+200B  (ZERO WIDTH SPACE)
    '1' → U+200C  (ZERO WIDTH NON-JOINER)
  A sentinel U+200D (ZERO WIDTH JOINER) marks start and end of the payload.

Payload format (before encoding):  "<employee_id>|<hmac_hex>"
  HMAC-SHA256 over "<employee_id>|<file_domain>" using a per-install secret key.
  This means a mark can only be verified by the same installation, and nobody
  can forge a mark pointing at a different employee.

The encoded block is injected after the first newline in the text so it is
invisible in any normal viewer but survives copy-paste and re-upload.
"""

import os
import hmac
import hashlib

# ── Secret key (auto-generated once per install, stored in models_store/) ────
_KEY_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "models_store", "canary.key"
)

def _get_key() -> bytes:
    path = os.path.abspath(_KEY_PATH)
    if os.path.exists(path):
        return open(path, "rb").read()
    key = os.urandom(32)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(key)
    return key


# ── Zero-width character alphabet ────────────────────────────────────────────
_ZW0      = "\u200b"   # bit 0
_ZW1      = "\u200c"   # bit 1
_SENTINEL = "\u200d"   # start/end marker


def _str_to_bits(s: str) -> str:
    return "".join(f"{b:08b}" for b in s.encode())

def _bits_to_str(bits: str) -> str:
    chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
    return bytes(int(c, 2) for c in chars if len(c) == 8).decode(errors="replace")

def _encode_payload(payload: str) -> str:
    bits = _str_to_bits(payload)
    zw   = "".join(_ZW1 if b == "1" else _ZW0 for b in bits)
    return _SENTINEL + zw + _SENTINEL

def _decode_payload(text: str) -> str | None:
    start = text.find(_SENTINEL)
    if start == -1:
        return None
    end = text.find(_SENTINEL, start + 1)
    if end == -1:
        return None
    zw_block = text[start + 1 : end]
    bits = "".join("1" if c == _ZW1 else "0" for c in zw_block if c in (_ZW0, _ZW1))
    return _bits_to_str(bits)


# ── HMAC helpers ──────────────────────────────────────────────────────────────
def _sign(employee_id: str, file_domain: str) -> str:
    msg = f"{employee_id}|{file_domain}".encode()
    return hmac.new(_get_key(), msg, hashlib.sha256).hexdigest()

def _verify(employee_id: str, file_domain: str, sig: str) -> bool:
    expected = _sign(employee_id, file_domain)
    return hmac.compare_digest(expected, sig)


# ── Public API ────────────────────────────────────────────────────────────────
def embed(text: str, employee_id: str, file_domain: str) -> str:
    """Return a copy of *text* with an invisible canary mark for *employee_id*."""
    sig     = _sign(employee_id, file_domain)
    payload = f"{employee_id}|{file_domain}|{sig}"
    mark    = _encode_payload(payload)

    # Inject after first newline (or at end if no newline)
    idx = text.find("\n")
    if idx == -1:
        return text + mark
    return text[: idx + 1] + mark + text[idx + 1 :]


def decode(text: str) -> dict:
    """
    Attempt to extract and verify a canary mark from *text*.
    Returns:
      { found: bool, employee_id, file_domain, valid_signature, tampered }
    """
    payload = _decode_payload(text)
    if not payload:
        return {"found": False}

    parts = payload.split("|")
    if len(parts) != 3:
        return {"found": True, "employee_id": None, "file_domain": None,
                "valid_signature": False, "tampered": True}

    employee_id, file_domain, sig = parts
    valid = _verify(employee_id, file_domain, sig)
    return {
        "found": True,
        "employee_id": employee_id,
        "file_domain": file_domain,
        "valid_signature": valid,
        "tampered": not valid,
    }
