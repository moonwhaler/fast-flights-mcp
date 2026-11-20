"""Password hashing (argon2id) and password policy."""

from __future__ import annotations

import re
from functools import lru_cache
from importlib import resources

import anyio
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP-recommended argon2id baseline (m=19 MiB, t=2, p=1); cheap enough for a small VPS.
_hasher = PasswordHasher(time_cost=2, memory_cost=19 * 1024, parallelism=1, hash_len=32, salt_len=16)
# Bound concurrent hashing so a burst of logins can't exhaust memory.
_limiter = anyio.CapacityLimiter(3)
# Verified against unknown usernames so timing does not reveal whether an account exists.
_DUMMY_HASH = _hasher.hash("dummy-password-for-constant-time")

USER_MIN_LENGTH = 12
ADMIN_MIN_LENGTH = 14
MAX_LENGTH = 256


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, encoded: str | None) -> bool:
    """Constant-ish time verification; `encoded=None` burns the same work and returns False."""
    try:
        return _hasher.verify(encoded or _DUMMY_HASH, password) and encoded is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


async def hash_password_async(password: str) -> str:
    return await anyio.to_thread.run_sync(hash_password, password, limiter=_limiter)


async def verify_password_async(password: str, encoded: str | None) -> bool:
    return await anyio.to_thread.run_sync(verify_password, password, encoded, limiter=_limiter)


@lru_cache(maxsize=1)
def _common() -> frozenset[str]:
    text = (resources.files("flights_mcp.security") / "common_passwords.txt").read_text(encoding="utf-8")
    return frozenset(line.strip() for line in text.splitlines() if line.strip())


def _variants(password: str) -> set[str]:
    low = password.lower()
    core = re.sub(r"^[\d\W_]+|[\d\W_]+$", "", low)
    return {low, core}


def password_problems(password: str, *, username: str = "", min_length: int = USER_MIN_LENGTH) -> list[str]:
    """Return human-readable reasons why a password is not acceptable (empty list = ok)."""
    problems: list[str] = []
    if len(password) < min_length:
        problems.append(f"Use at least {min_length} characters.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Use at most {MAX_LENGTH} characters.")
    if len(set(password)) < 5:
        problems.append("Use more different characters.")
    if any(v and v in _common() for v in _variants(password)):
        problems.append("This password is too common.")
    if username and len(username) >= 3 and username.lower() in password.lower():
        problems.append("The password must not contain your username.")
    return problems
