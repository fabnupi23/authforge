"""Test fixtures.

Integration tests run against a real PostgreSQL database given by
``AUTHFORGE_TEST_DATABASE_URL`` (read from the environment or the local ``.env``).
The schema is built by running the real Alembic migrations.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import text

from authforge.core.config import Settings
from authforge.core.rate_limit import SlidingWindowRateLimiter
from authforge.main import create_app

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "correct-horse-battery-staple"
TEST_JWT_SECRET = "test-secret-that-is-long-enough-for-hs256-0123456789"


def _test_database_url() -> str:
    url = os.environ.get("AUTHFORGE_TEST_DATABASE_URL")
    env_file = ROOT / ".env"
    if not url and env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("AUTHFORGE_TEST_DATABASE_URL="):
                url = line.split("=", 1)[1].strip()
    if not url:
        pytest.exit("AUTHFORGE_TEST_DATABASE_URL is not set", returncode=2)
    if not url.rsplit("/", 1)[-1].endswith("_test"):
        pytest.exit("Refusing to run: the test database name must end with '_test'", returncode=2)
    return url


@pytest.fixture(scope="session")
def settings() -> Settings:
    return Settings(
        database_url=_test_database_url(),
        jwt_secret=TEST_JWT_SECRET,
        environment="test",
        log_json=False,
        log_level="WARNING",
        _env_file=None,
    )


def _alembic(settings: Settings, *args: str) -> None:
    env = {
        **os.environ,
        "AUTHFORGE_DATABASE_URL": settings.database_url,
        "AUTHFORGE_JWT_SECRET": TEST_JWT_SECRET,
    }
    subprocess.run(  # noqa: S603 - fixed argv, no user input
        [sys.executable, "-m", "alembic", *args],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )


@pytest.fixture(scope="session")
def migrated(settings: Settings) -> None:
    """Rebuild the test schema with the real migrations (also exercises downgrade)."""
    _alembic(settings, "downgrade", "base")
    _alembic(settings, "upgrade", "head")


@pytest.fixture(scope="session")
async def app(settings: Settings, migrated: None) -> AsyncIterator[object]:
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c


@pytest.fixture(autouse=True)
async def _clean_state(request: pytest.FixtureRequest) -> AsyncIterator[None]:
    """Empty user data and reset the rate limiter after every integration test."""
    yield
    if "app" not in request.fixturenames:
        return
    application = request.getfixturevalue("app")
    async with application.state.engine.begin() as conn:
        await conn.execute(text("TRUNCATE users, refresh_tokens, user_roles CASCADE"))
        await conn.execute(text("DELETE FROM roles WHERE NOT is_system"))
    settings_ = application.state.settings
    application.state.login_rate_limiter = SlidingWindowRateLimiter(
        settings_.login_rate_limit_attempts, settings_.login_rate_limit_window_seconds
    )


# --------------------------------------------------------------------- helpers


@dataclass
class Account:
    email: str
    id: str
    access_token: str
    refresh_token: str

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}


async def register(client: httpx.AsyncClient, email: str, password: str = PASSWORD) -> str:
    response = await client.post(
        "/api/v1/auth/register", json={"email": email, "password": password, "full_name": "Test"}
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


async def login(client: httpx.AsyncClient, email: str, password: str = PASSWORD) -> httpx.Response:
    return await client.post("/api/v1/auth/login", data={"username": email, "password": password})


async def create_account(
    client: httpx.AsyncClient,
    email: str,
    roles: list[str] | None = None,
    *,
    admin: Account | None = None,
) -> Account:
    """Register + (optionally) assign roles through the API + log in."""
    user_id = await register(client, email)
    if roles is not None:
        assert admin is not None
        r = await client.put(
            f"/api/v1/users/{user_id}/roles", json={"roles": roles}, headers=admin.headers
        )
        assert r.status_code == 200, r.text
    tokens = (await login(client, email)).json()
    return Account(email, user_id, tokens["access_token"], tokens["refresh_token"])


@pytest.fixture
async def admin(client: httpx.AsyncClient, settings: Settings) -> Account:
    """An administrator created through the CLI code path."""
    from authforge.cli import create_admin

    assert await create_admin("admin@example.com", PASSWORD, settings) == "created"
    tokens = (await login(client, "admin@example.com")).json()
    me = (
        await client.get(
            "/api/v1/users/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
        )
    ).json()
    return Account("admin@example.com", me["id"], tokens["access_token"], tokens["refresh_token"])
