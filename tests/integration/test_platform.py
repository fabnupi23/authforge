"""Health, security headers, error handling and the admin CLI."""

from __future__ import annotations

from authforge import cli
from tests.conftest import PASSWORD, login


async def test_health(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok", "version": "1.0.0"}


class _UnreachableEngine:
    def connect(self):
        raise ConnectionRefusedError("database is down")


async def test_health_reports_503_when_database_is_down(client, app):
    # Starlette's State is not monkeypatch-friendly, so swap and restore explicitly.
    real_engine = app.state.engine
    app.state.engine = _UnreachableEngine()
    try:
        response = await client.get("/health")
    finally:
        app.state.engine = real_engine
    assert response.status_code == 503
    assert response.json()["database"] == "unavailable"
    assert "database is down" not in response.text


async def test_security_headers_and_request_id(client):
    response = await client.get("/health", headers={"X-Request-ID": "abc-123"})
    assert response.headers["X-Request-ID"] == "abc-123"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    generated = await client.get("/health", headers={"X-Request-ID": "x" * 200})
    assert len(generated.headers["X-Request-ID"]) == 32  # oversized ids are replaced


async def test_openapi_exposes_versioned_routes(client):
    paths = (await client.get("/openapi.json")).json()["paths"]
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/users/{user_id}/roles" in paths


async def test_unexpected_errors_are_not_leaked(app, monkeypatch):
    import httpx

    from authforge.services.admin import RoleService

    async def boom(self):
        raise RuntimeError("database password is hunter2")

    monkeypatch.setattr(RoleService, "list_roles", boom)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        token = await _admin_token(c, app)
        response = await c.get("/api/v1/roles", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error", "code": "internal_error"}
    assert "hunter2" not in response.text


async def _admin_token(client, app) -> str:
    await cli.create_admin("boom-admin@example.com", PASSWORD, app.state.settings)
    token: str = (await login(client, "boom-admin@example.com")).json()["access_token"]
    return token


async def test_cli_creates_then_promotes(client, settings):
    assert await cli.create_admin("cli@example.com", PASSWORD, settings) == "created"
    assert await cli.create_admin("CLI@example.com", PASSWORD, settings) == "promoted"
    await client.post(
        "/api/v1/auth/register", json={"email": "existing@example.com", "password": PASSWORD}
    )
    assert await cli.create_admin("existing@example.com", PASSWORD, settings) == "promoted"
    token = (await login(client, "existing@example.com")).json()["access_token"]
    me = (await client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token}"})).json()
    assert me["roles"] == ["admin", "user"]


def test_cli_rejects_weak_password(monkeypatch, capsys):
    monkeypatch.setenv("AUTHFORGE_ADMIN_PASSWORD", "short")
    assert cli.main(["create-admin", "--email", "weak@example.com"]) == 2
    assert "Invalid password" in capsys.readouterr().err
