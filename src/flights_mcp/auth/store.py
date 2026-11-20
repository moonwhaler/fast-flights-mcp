"""OAuth persistence: clients, pending authorizations, codes, token families.

Secrets the server only needs to recognise (pending request ids, codes, access and
refresh tokens) are stored as SHA-256 hashes. Client records are stored as issued,
because the SDK compares the client secret against them.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from typing import Any

from ..db import Database, token_hash

__all__ = ["Store", "token_hash"]

_TOUCH_INTERVAL = 60  # seconds between last_used_at updates for a family


class Store:
    def __init__(self, db: Database) -> None:
        self.db = db

    # -- housekeeping ------------------------------------------------------

    def purge_expired(self) -> None:
        now = int(time.time())
        with self.db.transaction() as conn:
            for table in ("pending_authorizations", "auth_codes", "refresh_tokens", "access_tokens"):
                conn.execute(f"DELETE FROM {table} WHERE expires_at < ?", (now,))
            conn.execute(
                "DELETE FROM token_families WHERE family_id NOT IN (SELECT family_id FROM refresh_tokens)"
                " AND family_id NOT IN (SELECT family_id FROM access_tokens)"
            )

    def revoke_all(self) -> int:
        with self.db.transaction() as conn:
            n = 0
            for table in ("pending_authorizations", "auth_codes", "token_families"):
                n += conn.execute(f"DELETE FROM {table}").rowcount
            return n

    # -- clients -----------------------------------------------------------

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT info FROM clients WHERE client_id = ?", (client_id,))
        return json.loads(row["info"]) if row else None

    def touch_client(self, client_id: str) -> None:
        self.db.execute("UPDATE clients SET last_used_at = ? WHERE client_id = ?", (int(time.time()), client_id))

    def add_client(self, client_id: str, info: dict[str, Any], max_clients: int) -> None:
        now = int(time.time())
        with self.db.transaction() as conn:
            count = conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
            if count >= max_clients:
                # Evict least recently used clients without any live connection first.
                victims = conn.execute(
                    """
                    SELECT client_id FROM clients
                    ORDER BY EXISTS (SELECT 1 FROM token_families f WHERE f.client_id = clients.client_id),
                             last_used_at ASC
                    LIMIT ?
                    """,
                    (count - max_clients + 1,),
                ).fetchall()
                for victim in victims:
                    for table in ("clients", "pending_authorizations", "auth_codes", "token_families"):
                        conn.execute(f"DELETE FROM {table} WHERE client_id = ?", (victim["client_id"],))
            conn.execute(
                "INSERT OR REPLACE INTO clients (client_id, info, created_at, last_used_at) VALUES (?, ?, ?, ?)",
                (client_id, json.dumps(info), now, now),
            )

    def count_clients(self) -> int:
        row = self.db.one("SELECT COUNT(*) AS n FROM clients")
        return int(row["n"]) if row else 0

    # -- pending authorizations -------------------------------------------

    def put_pending(self, request_id: str, client_id: str, data: dict[str, Any], ttl: int) -> None:
        self.db.execute(
            "INSERT INTO pending_authorizations (id_hash, client_id, data, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash(request_id), client_id, json.dumps(data), int(time.time()) + ttl),
        )

    def get_pending(self, request_id: str) -> dict[str, Any] | None:
        row = self.db.one(
            "SELECT client_id, data FROM pending_authorizations WHERE id_hash = ? AND expires_at >= ?",
            (token_hash(request_id), int(time.time())),
        )
        if not row:
            return None
        return {**json.loads(row["data"]), "client_id": row["client_id"]}

    def pop_pending(self, request_id: str) -> dict[str, Any] | None:
        key = token_hash(request_id)
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT client_id, data FROM pending_authorizations WHERE id_hash = ? AND expires_at >= ?",
                (key, int(time.time())),
            ).fetchone()
            conn.execute("DELETE FROM pending_authorizations WHERE id_hash = ?", (key,))
        if not row:
            return None
        return {**json.loads(row["data"]), "client_id": row["client_id"]}

    # -- authorization codes ----------------------------------------------

    def put_code(self, code: str, client_id: str, user_id: int, data: dict[str, Any], expires_at: int) -> None:
        self.db.execute(
            "INSERT INTO auth_codes (code_hash, client_id, user_id, data, expires_at) VALUES (?, ?, ?, ?, ?)",
            (token_hash(code), client_id, user_id, json.dumps(data), expires_at),
        )

    def get_code(self, code: str) -> dict[str, Any] | None:
        row = self.db.one(
            "SELECT client_id, user_id, data, expires_at FROM auth_codes WHERE code_hash = ?", (token_hash(code),)
        )
        if not row:
            return None
        return {
            **json.loads(row["data"]),
            "client_id": row["client_id"],
            "user_id": int(row["user_id"]),
            "expires_at": int(row["expires_at"]),
        }

    def delete_code(self, code: str) -> bool:
        return self.db.execute("DELETE FROM auth_codes WHERE code_hash = ?", (token_hash(code),)).rowcount > 0

    # -- token families ----------------------------------------------------

    def issue_tokens(
        self,
        *,
        user_id: int,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        access_token: str,
        access_expires_at: int,
        refresh_token: str,
        refresh_expires_at: int,
        family_id: str | None = None,
        consume_refresh: str | None = None,
    ) -> str | None:
        """Store a new token pair. Starts a new family unless `family_id` is given.

        With `consume_refresh`, the old refresh token is deleted atomically; returns None
        if it was already used (replay), in which case nothing is issued.
        """
        now = int(time.time())
        scope_str = " ".join(scopes)
        with self.db.transaction() as conn:
            if consume_refresh is not None:
                deleted = conn.execute(
                    "DELETE FROM refresh_tokens WHERE token_hash = ?", (token_hash(consume_refresh),)
                ).rowcount
                if not deleted:
                    return None
            if family_id is None:
                family_id = secrets.token_urlsafe(16)
                conn.execute(
                    "INSERT INTO token_families (family_id, user_id, client_id, created_at, last_used_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (family_id, user_id, client_id, now, now),
                )
            else:
                conn.execute("UPDATE token_families SET last_used_at = ? WHERE family_id = ?", (now, family_id))
            conn.execute(
                "INSERT INTO refresh_tokens (token_hash, family_id, scopes, resource, expires_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash(refresh_token), family_id, scope_str, resource, refresh_expires_at),
            )
            conn.execute(
                "INSERT INTO access_tokens (token_hash, family_id, scopes, resource, expires_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash(access_token), family_id, scope_str, resource, access_expires_at),
            )
        return family_id

    _TOKEN_SELECT = """
        SELECT t.scopes, t.resource, t.expires_at, f.family_id, f.user_id, f.client_id, f.last_used_at
        FROM {table} t JOIN token_families f ON f.family_id = t.family_id
        WHERE t.token_hash = ?
    """

    def get_access_token(self, token: str) -> sqlite3.Row | None:
        return self.db.one(self._TOKEN_SELECT.format(table="access_tokens"), (token_hash(token),))

    def get_refresh_token(self, token: str) -> sqlite3.Row | None:
        return self.db.one(self._TOKEN_SELECT.format(table="refresh_tokens"), (token_hash(token),))

    def touch_family(self, family_id: str, last_used_at: int) -> None:
        now = int(time.time())
        if now - last_used_at >= _TOUCH_INTERVAL:
            self.db.execute("UPDATE token_families SET last_used_at = ? WHERE family_id = ?", (now, family_id))

    def delete_access_token(self, token: str) -> None:
        self.db.execute("DELETE FROM access_tokens WHERE token_hash = ?", (token_hash(token),))

    def revoke_family(self, family_id: str) -> bool:
        return self.db.execute("DELETE FROM token_families WHERE family_id = ?", (family_id,)).rowcount > 0

    def revoke_user_families(self, user_id: int) -> int:
        return self.db.execute("DELETE FROM token_families WHERE user_id = ?", (user_id,)).rowcount

    def family_of_token(self, token: str) -> str | None:
        row = self.db.one(
            "SELECT family_id FROM refresh_tokens WHERE token_hash = ?"
            " UNION SELECT family_id FROM access_tokens WHERE token_hash = ?",
            (token_hash(token), token_hash(token)),
        )
        return row["family_id"] if row else None

    def list_families(self, user_id: int) -> list[dict[str, Any]]:
        rows = self.db.all(
            """
            SELECT f.family_id, f.client_id, f.created_at, f.last_used_at, c.info
            FROM token_families f LEFT JOIN clients c ON c.client_id = f.client_id
            WHERE f.user_id = ? ORDER BY f.last_used_at DESC
            """,
            (user_id,),
        )
        result = []
        for row in rows:
            info = json.loads(row["info"]) if row["info"] else {}
            result.append(
                {
                    "family_id": row["family_id"],
                    "client_name": (info.get("client_name") or "Unknown client")[:80],
                    "created_at": row["created_at"],
                    "last_used_at": row["last_used_at"],
                }
            )
        return result
