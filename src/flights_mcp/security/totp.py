"""RFC 6238 TOTP (SHA-1, 6 digits, 30 s) with replay protection, plus QR rendering."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

import segno

DIGITS = 6
PERIOD = 30
WINDOW = 1  # accept codes from the previous/next step to tolerate clock drift


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def hotp(secret: str, counter: int, digits: int = DIGITS, digest=hashlib.sha1) -> str:
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // PERIOD)


def code_at(secret: str, now: float | None = None) -> str:
    return hotp(secret, current_step(now))


def verify(secret: str, code: str, *, last_step: int | None, now: float | None = None) -> int | None:
    """Return the matched time step if `code` is valid and newer than `last_step`, else None."""
    code = "".join(ch for ch in code if ch.isascii() and ch.isdigit())
    if len(code) != DIGITS or not secret:
        return None
    step = current_step(now)
    matched: int | None = None
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if hmac.compare_digest(hotp(secret, candidate), code):
            matched = candidate
    if matched is None or (last_step is not None and matched <= last_step):
        return None
    return matched


def provisioning_uri(secret: str, account: str, issuer: str) -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"


def qr_data_uri(uri: str) -> str:
    """QR code as an SVG data URI (works under a strict CSP via img-src data:)."""
    return segno.make(uri, error="m").svg_data_uri(scale=6, border=2, dark="#0f172a", light="#ffffff")
