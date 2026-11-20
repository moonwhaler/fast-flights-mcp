import pytest

from flights_mcp.auth.passwords import hash_password
from flights_mcp.config import Settings

PASSWORD = "correct-horse-battery"
PASSWORD_HASH = hash_password(PASSWORD)


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        public_url="http://localhost:8000",
        auth_password_hash=PASSWORD_HASH,
        data_dir=tmp_path,
        cache_ttl=0,
    )


@pytest.fixture
def anyio_backend():
    return "asyncio"
