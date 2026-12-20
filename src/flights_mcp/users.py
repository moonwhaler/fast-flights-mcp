"""Users, tool permissions, invites, quotas and the activity log."""

from __future__ import annotations

import re
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from .db import Database, token_hash

TOOL_CATALOG: dict[str, dict[str, str]] = {
    "search_flights": {"label": "Search flights", "hint": "One-way and round-trip search"},
    "cheapest_dates": {"label": "Cheapest dates", "hint": "Compare up to 7 departure days"},
    "multi_city": {"label": "Multi-city", "hint": "2–6 legs, priced per leg"},
    "find_airport": {"label": "Find airport", "hint": "City → IATA code (no Google request)"},
}
ALL_TOOLS = tuple(TOOL_CATALOG)

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
INVITE_TTL = 72 * 3600
STATUSES = ("invited", "active", "disabled")


class UserError(ValueError):
    """Invalid input for a user operation (message is safe to show)."""


@dataclass
class User:
    id: int
    username: str
    display_name: str
    password_hash: str | None
    status: str
    expires_at: int | None
    daily_quota: int
    created_at: int
    last_seen_at: int | None
    tools: set[str] = field(default_factory=set)

    @property
    def name(self) -> str:
        return self.display_name or self.username

    def is_expired(self, now: float | None = None) -> bool:
        return self.expires_at is not None and self.expires_at <= (now or time.time())

    def can_sign_in(self, now: float | None = None) -> bool:
        return self.status == "active" and self.password_hash is not None and not self.is_expired(now)

    @property
    def state(self) -> str:
        """Display state: active | invited | disabled | expired."""
        if self.status == "active" and self.is_expired():
            return "expired"
        return self.status


def normalize_username(value: str) -> str:
    username = value.strip().lower()
    if not USERNAME_RE.match(username):
        raise UserError("Username: 3–32 characters, lowercase letters, digits, dot, dash or underscore.")
    return username


class UserStore:
    def __init__(self, db: Database, timezone: str = "Europe/Berlin", default_quota: int = 100) -> None:
        self.db = db
        self.tz = ZoneInfo(timezone)
        self.default_quota = default_quota

    # -- users -------------------------------------------------------------

    def _from_row(self, row: sqlite3.Row) -> User:
        user = User(**{k: row[k] for k in row.keys() if k in User.__dataclass_fields__ and k != "tools"})
        user.tools = {r["tool"] for r in self.db.all("SELECT tool FROM user_tools WHERE user_id = ?", (user.id,))}
        return user

    def get(self, user_id: int) -> User | None:
        row = self.db.one("SELECT * FROM users WHERE id = ?", (user_id,))
        return self._from_row(row) if row else None

    def by_username(self, username: str) -> User | None:
        row = self.db.one("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
        return self._from_row(row) if row else None

    def list(self) -> list[User]:
        return [self._from_row(r) for r in self.db.all("SELECT * FROM users ORDER BY username")]

    def create(
        self,
        username: str,
        *,
        display_name: str = "",
        tools: list[str] | set[str] | None = None,
        daily_quota: int | None = None,
        expires_at: int | None = None,
    ) -> User:
        username = normalize_username(username)
        selected = set(ALL_TOOLS if tools is None else tools)
        if unknown := selected - set(ALL_TOOLS):
            raise UserError(f"Unknown tools: {', '.join(sorted(unknown))}")
        quota = self.default_quota if daily_quota is None else daily_quota
        self._check_quota(quota)
        now = int(time.time())
        try:
            with self.db.transaction() as conn:
                cur = conn.execute(
                    "INSERT INTO users (username, display_name, status, expires_at, daily_quota, created_at)"
                    " VALUES (?, ?, 'invited', ?, ?, ?)",
                    (username, display_name.strip()[:60], expires_at, quota, now),
                )
                user_id = int(cur.lastrowid or 0)
                conn.executemany(
                    "INSERT INTO user_tools (user_id, tool) VALUES (?, ?)", [(user_id, t) for t in sorted(selected)]
                )
        except sqlite3.IntegrityError as exc:
            raise UserError(f"The username “{username}” is already taken.") from exc
        user = self.get(user_id)
        assert user is not None
        return user

    @staticmethod
    def _check_quota(quota: int) -> None:
        if not 0 <= quota <= 10_000:
            raise UserError("Daily quota must be between 0 and 10000.")

    def update(
        self,
        user_id: int,
        *,
        display_name: str,
        tools: set[str],
        daily_quota: int,
        expires_at: int | None,
    ) -> None:
        if unknown := tools - set(ALL_TOOLS):
            raise UserError(f"Unknown tools: {', '.join(sorted(unknown))}")
        self._check_quota(daily_quota)
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE users SET display_name = ?, daily_quota = ?, expires_at = ? WHERE id = ?",
                (display_name.strip()[:60], daily_quota, expires_at, user_id),
            )
            conn.execute("DELETE FROM user_tools WHERE user_id = ?", (user_id,))
            conn.executemany("INSERT INTO user_tools (user_id, tool) VALUES (?, ?)", [(user_id, t) for t in sorted(tools)])

    def set_status(self, user_id: int, status: str) -> None:
        if status not in STATUSES:
            raise UserError("Invalid status")
        self.db.execute("UPDATE users SET status = ? WHERE id = ?", (status, user_id))

    def delete(self, user_id: int) -> None:
        self.db.execute("DELETE FROM users WHERE id = ?", (user_id,))

    def touch(self, user_id: int) -> None:
        self.db.execute("UPDATE users SET last_seen_at = ? WHERE id = ?", (int(time.time()), user_id))

    def set_password(self, user_id: int, password_hash: str) -> None:
        self.db.execute(
            "UPDATE users SET password_hash = ?, status = CASE WHEN status = 'invited' THEN 'active' ELSE status END"
            " WHERE id = ?",
            (password_hash, user_id),
        )

    # -- invites / reset links ------------------------------------------------

    def create_invite(self, user_id: int, purpose: str = "invite", ttl: int = INVITE_TTL) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.db.transaction() as conn:
            # Only the newest link of a user stays valid.
            conn.execute("DELETE FROM invites WHERE user_id = ? AND used_at IS NULL", (user_id,))
            conn.execute(
                "INSERT INTO invites (token_hash, user_id, purpose, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash(token), user_id, purpose, now + ttl, now),
            )
        return token

    def get_invite(self, token: str) -> tuple[User, str, int] | None:
        """Return (user, purpose, expires_at) for a valid, unused link."""
        row = self.db.one(
            "SELECT user_id, purpose, expires_at FROM invites"
            " WHERE token_hash = ? AND used_at IS NULL AND expires_at >= ?",
            (token_hash(token), int(time.time())),
        )
        if not row:
            return None
        user = self.get(int(row["user_id"]))
        if user is None or user.status == "disabled":
            return None
        return user, row["purpose"], int(row["expires_at"])

    def consume_invite(self, token: str) -> bool:
        return (
            self.db.execute(
                "UPDATE invites SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at >= ?",
                (int(time.time()), token_hash(token), int(time.time())),
            ).rowcount
            > 0
        )

    def pending_invite(self, user_id: int) -> dict[str, Any] | None:
        row = self.db.one(
            "SELECT purpose, expires_at FROM invites WHERE user_id = ? AND used_at IS NULL AND expires_at >= ?",
            (user_id, int(time.time())),
        )
        return dict(row) if row else None

    # -- quota -----------------------------------------------------------------

    def today(self) -> str:
        return datetime.now(self.tz).date().isoformat()

    def usage_today(self, user_id: int) -> int:
        row = self.db.one("SELECT count FROM quota_usage WHERE user_id = ? AND day = ?", (user_id, self.today()))
        return int(row["count"]) if row else 0

    def usage_map(self) -> dict[int, int]:
        rows = self.db.all("SELECT user_id, count FROM quota_usage WHERE day = ?", (self.today(),))
        return {int(r["user_id"]): int(r["count"]) for r in rows}

    def try_charge(self, user_id: int, amount: int) -> tuple[bool, int, int]:
        """Atomically add `amount` to today's usage if it stays within the quota.

        Returns (allowed, used_after, quota)."""
        day = self.today()
        with self.db.transaction() as conn:
            row = conn.execute("SELECT daily_quota FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                return False, 0, 0
            quota = int(row["daily_quota"])
            conn.execute("INSERT OR IGNORE INTO quota_usage (user_id, day, count) VALUES (?, ?, 0)", (user_id, day))
            updated = conn.execute(
                "UPDATE quota_usage SET count = count + ? WHERE user_id = ? AND day = ? AND count + ? <= ?",
                (amount, user_id, day, amount, quota),
            ).rowcount
            used = conn.execute(
                "SELECT count FROM quota_usage WHERE user_id = ? AND day = ?", (user_id, day)
            ).fetchone()["count"]
        return bool(updated), int(used), quota

    def refund(self, user_id: int, amount: int) -> None:
        self.db.execute(
            "UPDATE quota_usage SET count = MAX(0, count - ?) WHERE user_id = ? AND day = ?",
            (amount, user_id, self.today()),
        )

    # -- activity ----------------------------------------------------------------

    def log(
        self,
        *,
        actor: str,
        kind: str,
        status: str,
        user: User | None = None,
        tool: str | None = None,
        summary: str | None = None,
        duration_ms: int | None = None,
        ip: str | None = None,
    ) -> None:
        self.db.execute(
            "INSERT INTO activity (ts, actor, user_id, username, kind, tool, summary, status, duration_ms, ip)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                int(time.time()),
                actor[:80],
                user.id if user else None,
                user.username if user else None,
                kind,
                tool,
                (summary or "")[:300] or None,
                status,
                duration_ms,
                ip,
            ),
        )

    def activity(
        self,
        *,
        user_id: int | None = None,
        kind: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where, params = [], []
        if user_id is not None:
            where.append("user_id = ?")
            params.append(user_id)
        if kind:
            where.append("kind = ?")
            params.append(kind)
        if status:
            where.append("status = ?")
            params.append(status)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        total = self.db.one(f"SELECT COUNT(*) AS n FROM activity {clause}", tuple(params))
        rows = self.db.all(
            f"SELECT * FROM activity {clause} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        )
        return [dict(r) for r in rows], int(total["n"]) if total else 0

    def prune_activity(self, retention_days: int) -> int:
        cutoff = int(time.time()) - retention_days * 86400
        n = self.db.execute("DELETE FROM activity WHERE ts < ?", (cutoff,)).rowcount
        self.db.execute("DELETE FROM quota_usage WHERE day < date('now', '-35 days')")
        return n
