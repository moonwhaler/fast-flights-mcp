"""SQLite persistence for OAuth clients, pending authorizations, codes and tokens.

Secrets that the server only needs to recognise (pending request ids, authorization
codes, access and refresh tokens) are stored as SHA-256 hashes. Client records are
stored as issued because the SDK compares the client secret against them.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    info TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_authorizations (
    id_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    data TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    data TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,
    resource TEXT,
    expires_at INTEGER NOT NULL,
    refresh_hash TEXT
);
CREATE INDEX IF NOT EXISTS access_tokens_refresh ON access_tokens(refresh_hash);
"""


def token_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Store:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def _one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    # -- housekeeping ------------------------------------------------------

    def purge_expired(self) -> None:
        now = int(time.time())
        with self._lock:
            for table in ("pending_authorizations", "auth_codes", "refresh_tokens", "access_tokens"):
                self._conn.execute(f"DELETE FROM {table} WHERE expires_at < ?", (now,))

    def revoke_all(self) -> int:
        with self._lock:
            n = 0
            for table in ("pending_authorizations", "auth_codes", "refresh_tokens", "access_tokens"):
                n += self._conn.execute(f"DELETE FROM {table}").rowcount
            return n

    # -- clients -----------------------------------------------------------

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT info FROM clients WHERE client_id = ?", (client_id,))
        return json.loads(row["info"]) if row else None

    def touch_client(self, client_id: str) -> None:
        self._exec("UPDATE clients SET last_used_at = ? WHERE client_id = ?", (int(time.time()), client_id))

    def add_client(self, client_id: str, info: dict[str, Any], max_clients: int) -> None:
        now = int(time.time())
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
            if count >= max_clients:
                # Evict least recently used clients that hold no live refresh token first.
                victims = self._conn.execute(
                    """
                    SELECT client_id FROM clients
                    ORDER BY (SELECT COUNT(*) FROM refresh_tokens r
                              WHERE r.client_id = clients.client_id AND r.expires_at >= ?) > 0,
                             last_used_at ASC
                    LIMIT ?
                    """,
                    (now, count - max_clients + 1),
                ).fetchall()
                for victim in victims:
                    self._delete_client_locked(victim["client_id"])
            self._conn.execute(
                "INSERT OR REPLACE INTO clients (client_id, info, created_at, last_used_at) VALUES (?, ?, ?, ?)",
                (client_id, json.dumps(info), now, now),
            )

    def _delete_client_locked(self, client_id: str) -> None:
        for table in ("clients", "pending_authorizations", "auth_codes", "refresh_tokens", "access_tokens"):
            self._conn.execute(f"DELETE FROM {table} WHERE client_id = ?", (client_id,))

    def count_clients(self) -> int:
        row = self._one("SELECT COUNT(*) AS n FROM clients")
        return int(row["n"]) if row else 0

    # -- pending authorizations -------------------------------------------

    def put_pending(self, request_id: str, client_id: str, data: dict[str, Any], ttl: int) -> None:
        self._exec(
            "INSERT INTO pending_authorizations (id_hash, client_id, data, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash(request_id), client_id, json.dumps(data), int(time.time()) + ttl),
        )

    def get_pending(self, request_id: str) -> dict[str, Any] | None:
        row = self._one(
            "SELECT client_id, data FROM pending_authorizations WHERE id_hash = ? AND expires_at >= ?",
            (token_hash(request_id), int(time.time())),
        )
        if not row:
            return None
        data = json.loads(row["data"])
        data["client_id"] = row["client_id"]
        return data

    def pop_pending(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            key = token_hash(request_id)
            row = self._conn.execute(
                "SELECT client_id, data FROM pending_authorizations WHERE id_hash = ? AND expires_at >= ?",
                (key, int(time.time())),
            ).fetchone()
            self._conn.execute("DELETE FROM pending_authorizations WHERE id_hash = ?", (key,))
        if not row:
            return None
        data = json.loads(row["data"])
        data["client_id"] = row["client_id"]
        return data

    # -- authorization codes ----------------------------------------------

    def put_code(self, code: str, client_id: str, data: dict[str, Any], expires_at: int) -> None:
        self._exec(
            "INSERT INTO auth_codes (code_hash, client_id, data, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash(code), client_id, json.dumps(data), expires_at),
        )

    def get_code(self, code: str) -> dict[str, Any] | None:
        row = self._one(
            "SELECT client_id, data, expires_at FROM auth_codes WHERE code_hash = ?", (token_hash(code),)
        )
        if not row:
            return None
        data = json.loads(row["data"])
        data["client_id"] = row["client_id"]
        data["expires_at"] = int(row["expires_at"])
        return data

    def delete_code(self, code: str) -> bool:
        return self._exec("DELETE FROM auth_codes WHERE code_hash = ?", (token_hash(code),)).rowcount > 0

    # -- tokens ------------------------------------------------------------

    def put_tokens(
        self,
        *,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        access_token: str,
        access_expires_at: int,
        refresh_token: str,
        refresh_expires_at: int,
    ) -> None:
        refresh_key = token_hash(refresh_token)
        scope_str = " ".join(scopes)
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.execute(
                    "INSERT INTO refresh_tokens (token_hash, client_id, scopes, resource, expires_at, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (refresh_key, client_id, scope_str, resource, refresh_expires_at, int(time.time())),
                )
                self._conn.execute(
                    "INSERT INTO access_tokens (token_hash, client_id, scopes, resource, expires_at, refresh_hash)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (token_hash(access_token), client_id, scope_str, resource, access_expires_at, refresh_key),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_access_token(self, token: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM access_tokens WHERE token_hash = ?", (token_hash(token),))

    def get_refresh_token(self, token: str) -> sqlite3.Row | None:
        return self._one("SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash(token),))

    def delete_refresh_token(self, token: str) -> bool:
        """Delete a refresh token. Returns False if it was already gone (replay)."""
        return self._exec("DELETE FROM refresh_tokens WHERE token_hash = ?", (token_hash(token),)).rowcount > 0

    def delete_access_token(self, token: str) -> None:
        self._exec("DELETE FROM access_tokens WHERE token_hash = ?", (token_hash(token),))

    def delete_access_tokens_for_refresh(self, refresh_token: str) -> None:
        self._exec("DELETE FROM access_tokens WHERE refresh_hash = ?", (token_hash(refresh_token),))
