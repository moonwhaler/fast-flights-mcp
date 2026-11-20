"""Admin accounts, one-time setup links and server-side sessions."""

from __future__ import annotations

import secrets
import sqlite3
import time
from dataclasses import dataclass

from ..db import Database, token_hash
from ..security import totp
from ..users import USERNAME_RE, UserError

SETUP_TTL = 15 * 60
SESSION_IDLE = 30 * 60
SESSION_ABSOLUTE = 12 * 3600


@dataclass
class Admin:
    id: int
    username: str
    password_hash: str | None
    totp_secret: str | None
    totp_last_step: int | None
    status: str
    created_at: int
    last_login_at: int | None


@dataclass
class Session:
    admin: Admin
    csrf_token: str
    created_at: int


class AdminStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _admin(row: sqlite3.Row | None) -> Admin | None:
        return Admin(**dict(row)) if row else None

    def get(self, admin_id: int) -> Admin | None:
        return self._admin(self.db.one("SELECT * FROM admins WHERE id = ?", (admin_id,)))

    def by_username(self, username: str) -> Admin | None:
        return self._admin(self.db.one("SELECT * FROM admins WHERE username = ?", (username.strip().lower(),)))

    def list(self) -> list[Admin]:
        return [Admin(**dict(r)) for r in self.db.all("SELECT * FROM admins ORDER BY username")]

    # -- setup links ---------------------------------------------------------

    def create_admin(self, username: str) -> str:
        """Create a pending admin; return a one-time setup token."""
        name = username.strip().lower()
        if not USERNAME_RE.match(name):
            raise UserError("Admin name: 3–32 characters, lowercase letters, digits, dot, dash or underscore.")
        try:
            self.db.execute(
                "INSERT INTO admins (username, status, created_at) VALUES (?, 'pending', ?)", (name, int(time.time()))
            )
        except sqlite3.IntegrityError as exc:
            raise UserError(f"Admin “{name}” already exists; use reset-admin instead.") from exc
        return self.new_setup_link(name)

    def new_setup_link(self, username: str) -> str:
        admin = self.by_username(username)
        if admin is None:
            raise UserError(f"No admin named “{username}”.")
        token = secrets.token_urlsafe(32)
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM admin_setup_links WHERE admin_id = ?", (admin.id,))
            conn.execute(
                "INSERT INTO admin_setup_links (token_hash, admin_id, totp_secret, expires_at) VALUES (?, ?, ?, ?)",
                (token_hash(token), admin.id, totp.new_secret(), int(time.time()) + SETUP_TTL),
            )
        return token

    def get_setup(self, token: str) -> tuple[Admin, str, int] | None:
        row = self.db.one(
            "SELECT admin_id, totp_secret, expires_at FROM admin_setup_links WHERE token_hash = ? AND expires_at >= ?",
            (token_hash(token), int(time.time())),
        )
        if not row:
            return None
        admin = self.get(int(row["admin_id"]))
        if admin is None or admin.status == "disabled":
            return None
        return admin, row["totp_secret"], int(row["expires_at"])

    def complete_setup(self, token: str, password_hash: str, totp_secret: str, step: int) -> bool:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT admin_id FROM admin_setup_links WHERE token_hash = ? AND expires_at >= ? AND totp_secret = ?",
                (token_hash(token), int(time.time()), totp_secret),
            ).fetchone()
            if not row:
                return False
            admin_id = int(row["admin_id"])
            conn.execute("DELETE FROM admin_setup_links WHERE admin_id = ?", (admin_id,))
            conn.execute(
                "UPDATE admins SET password_hash = ?, totp_secret = ?, totp_last_step = ?, status = 'active' WHERE id = ?",
                (password_hash, totp_secret, step, admin_id),
            )
            conn.execute("DELETE FROM admin_sessions WHERE admin_id = ?", (admin_id,))
        return True

    # -- credentials -----------------------------------------------------------

    def consume_totp_step(self, admin_id: int, step: int) -> bool:
        """Record a used TOTP step; False if it (or a later one) was already used (replay)."""
        return (
            self.db.execute(
                "UPDATE admins SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
                (step, admin_id, step),
            ).rowcount
            > 0
        )

    def set_password(self, admin_id: int, password_hash: str) -> None:
        self.db.execute("UPDATE admins SET password_hash = ? WHERE id = ?", (password_hash, admin_id))

    def mark_login(self, admin_id: int) -> None:
        self.db.execute("UPDATE admins SET last_login_at = ? WHERE id = ?", (int(time.time()), admin_id))

    # -- sessions ----------------------------------------------------------------

    def create_session(self, admin_id: int, ip: str, user_agent: str) -> str:
        sid = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.db.transaction() as conn:
            conn.execute(
                "DELETE FROM admin_sessions WHERE last_seen_at < ? OR created_at < ?",
                (now - SESSION_IDLE, now - SESSION_ABSOLUTE),
            )
            conn.execute(
                "INSERT INTO admin_sessions (id_hash, admin_id, csrf_token, created_at, last_seen_at, ip, user_agent)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (token_hash(sid), admin_id, secrets.token_urlsafe(32), now, now, ip, user_agent[:200]),
            )
        return sid

    def load_session(self, sid: str) -> Session | None:
        if not sid:
            return None
        now = int(time.time())
        row = self.db.one("SELECT * FROM admin_sessions WHERE id_hash = ?", (token_hash(sid),))
        if not row:
            return None
        if row["last_seen_at"] < now - SESSION_IDLE or row["created_at"] < now - SESSION_ABSOLUTE:
            self.delete_session(sid)
            return None
        admin = self.get(int(row["admin_id"]))
        if admin is None or admin.status != "active":
            self.delete_session(sid)
            return None
        if now - row["last_seen_at"] >= 30:
            self.db.execute("UPDATE admin_sessions SET last_seen_at = ? WHERE id_hash = ?", (now, token_hash(sid)))
        return Session(admin=admin, csrf_token=row["csrf_token"], created_at=int(row["created_at"]))

    def delete_session(self, sid: str) -> None:
        self.db.execute("DELETE FROM admin_sessions WHERE id_hash = ?", (token_hash(sid),))

    def delete_sessions(self, admin_id: int) -> int:
        return self.db.execute("DELETE FROM admin_sessions WHERE admin_id = ?", (admin_id,)).rowcount
