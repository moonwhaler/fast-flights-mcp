import base64
import sqlite3

from flights_mcp.db import SCHEMA_VERSION, Database
from flights_mcp.security import totp
from flights_mcp.security.passwords import hash_password, password_problems, verify_password
from flights_mcp.throttle import network_of

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


def test_totp_rfc6238_vectors():
    # RFC 6238 Appendix B (SHA-1, 8 digits)
    for t, expected in [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")]:
        assert totp.hotp(RFC_SECRET, t // 30, digits=8) == expected


def test_totp_window_and_replay():
    secret = totp.new_secret()
    now = 1_700_000_000
    code = totp.code_at(secret, now)
    step = totp.verify(secret, code, last_step=None, now=now)
    assert step == now // 30
    assert totp.verify(secret, code, last_step=step, now=now) is None  # replay
    assert totp.verify(secret, totp.code_at(secret, now - 30), last_step=None, now=now) is not None  # drift
    assert totp.verify(secret, totp.code_at(secret, now - 120), last_step=None, now=now) is None
    assert totp.verify(secret, "12345", last_step=None, now=now) is None
    assert totp.qr_data_uri(totp.provisioning_uri(secret, "a", "Issuer")).startswith("data:image/svg+xml")


def test_argon2_and_policy():
    encoded = hash_password("a-long-enough-password")
    assert encoded.startswith("$argon2id$")
    assert verify_password("a-long-enough-password", encoded)
    assert not verify_password("wrong", encoded)
    assert not verify_password("x", None)
    assert password_problems("short")
    assert "This password is too common." in password_problems("password12345")
    assert password_problems("alice-is-great-123", username="alice")
    assert password_problems("aaaaaaaaaaaaaa")
    assert password_problems("a quiet harbour at dawn") == []


def test_migration_from_v1_drops_tokens_keeps_clients(tmp_path):
    path = tmp_path / "old.sqlite3"
    conn = sqlite3.connect(path)
    from flights_mcp.db import MIGRATIONS

    conn.executescript(MIGRATIONS[0])
    conn.execute("INSERT INTO clients VALUES ('c1', '{\"client_id\": \"c1\"}', 1, 1)")
    conn.execute("INSERT INTO access_tokens VALUES ('h', 'c1', 'flights', NULL, 9999999999, NULL)")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()
    db = Database(path)
    assert db.version == SCHEMA_VERSION
    assert db.one("SELECT COUNT(*) AS n FROM clients")["n"] == 1
    assert db.one("SELECT COUNT(*) AS n FROM access_tokens")["n"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM users")["n"] == 0
    db.close()


def test_fresh_database_and_reopen(tmp_path):
    db = Database(tmp_path / "x.sqlite3")
    assert db.version == SCHEMA_VERSION
    db.close()
    db = Database(tmp_path / "x.sqlite3")
    assert db.version == SCHEMA_VERSION
    db.close()


def test_migration_from_unversioned_0_1_database_warns(tmp_path, caplog):
    import logging

    path = tmp_path / "v01.sqlite3"
    conn = sqlite3.connect(path)
    from flights_mcp.db import MIGRATIONS

    conn.executescript(MIGRATIONS[0])  # 0.1.x created the tables but left user_version = 0
    conn.commit()
    conn.close()
    with caplog.at_level(logging.WARNING, logger="flights_mcp.db"):
        db = Database(path)
    assert db.version == SCHEMA_VERSION
    assert any("signed out" in r.message for r in caplog.records)
    db.close()


def test_throttle_key_covers_an_ipv6_network():
    assert network_of("2001:db8:1:2::1") == network_of("2001:db8:1:2:ffff::9") != network_of("2001:db8:1:3::1")
    assert network_of("::ffff:203.0.113.7") == network_of("203.0.113.7") == "203.0.113.7"
    assert network_of("unknown") == "unknown"


def test_database_file_is_private(tmp_path):
    path = tmp_path / "x.sqlite3"
    path.touch(mode=0o644)
    db = Database(path)
    assert path.stat().st_mode & 0o777 == 0o600
    db.close()


def test_migration_from_v2_keeps_connections(tmp_path):
    from flights_mcp.db import MIGRATIONS

    path = tmp_path / "v2.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript(MIGRATIONS[0] + MIGRATIONS[1])
    conn.execute("INSERT INTO users (id, username, status, daily_quota, created_at) VALUES (1, 'alice', 'active', 5, 1)")
    conn.execute("INSERT INTO token_families VALUES ('f', 1, 'c', 1, 1)")
    conn.execute("INSERT INTO refresh_tokens VALUES ('h', 'f', 'flights', NULL, 9999999999)")
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()
    db = Database(path)
    assert db.version == SCHEMA_VERSION
    assert db.one("SELECT used_at FROM refresh_tokens WHERE token_hash = 'h'")["used_at"] is None
    db.close()


def test_totp_ignores_non_ascii_digits():
    assert totp.verify(totp.new_secret(), "١٢٣٤٥٦", last_step=None) is None
