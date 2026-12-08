"""Registration, login, token rotation, logout and password change."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from authforge.core.security import create_access_token
from tests.conftest import PASSWORD, create_account, login, register

# ---------------------------------------------------------------- register


async def test_register_returns_user_without_secrets(client):
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "Ada@Example.com", "password": PASSWORD, "full_name": "Ada"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "ada@example.com"  # normalised
    assert body["roles"] == ["user"]
    assert body["is_active"] is True
    assert "password" not in response.text
    assert "hashed_password" not in body


async def test_register_duplicate_email_is_case_insensitive(client):
    await register(client, "dup@example.com")
    response = await client.post(
        "/api/v1/auth/register", json={"email": "DUP@example.com", "password": PASSWORD}
    )
    assert response.status_code == 409
    assert response.json()["code"] == "conflict"


@pytest.mark.parametrize(
    "payload",
    [
        {"email": "not-an-email", "password": PASSWORD},
        {"email": "a@example.com", "password": "short"},
        {"email": "a@example.com", "password": "a" * 129},
        {"email": "a@example.com", "password": "abababababababab"},
        {"email": "a@example.com", "password": " " * 20},
        {"email": "a@example.com"},
    ],
)
async def test_register_validates_input(client, payload):
    assert (await client.post("/api/v1/auth/register", json=payload)).status_code == 422


# ------------------------------------------------------------------- login


async def test_login_returns_token_pair_and_disables_caching(client):
    await register(client, "bob@example.com")
    response = await login(client, "BOB@example.com")
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60
    assert body["access_token"]
    assert body["refresh_token"]
    assert response.headers["Cache-Control"] == "no-store"


async def test_login_failures_share_one_generic_message(client):
    await register(client, "carol@example.com")
    wrong_password = await login(client, "carol@example.com", "wrong-password-123")
    unknown_user = await login(client, "nobody@example.com", "wrong-password-123")
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert (
        wrong_password.json()
        == unknown_user.json()
        == {
            "detail": "Invalid email or password",
            "code": "authentication_failed",
        }
    )
    assert wrong_password.headers["WWW-Authenticate"] == "Bearer"


async def test_login_is_rate_limited_per_client_and_email(client):
    await register(client, "dave@example.com")
    for _ in range(5):
        assert (await login(client, "dave@example.com", "bad-password-123")).status_code == 401
    blocked = await login(client, "dave@example.com", PASSWORD)  # even the right password
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1
    # Another account from the same client is not affected.
    await register(client, "erin@example.com")
    assert (await login(client, "erin@example.com")).status_code == 200


async def test_successful_login_resets_the_failure_counter(client):
    await register(client, "frank@example.com")
    for _ in range(4):
        await login(client, "frank@example.com", "bad-password-123")
    assert (await login(client, "frank@example.com")).status_code == 200
    for _ in range(4):
        assert (await login(client, "frank@example.com", "bad-password-123")).status_code == 401


# --------------------------------------------------------------- /users/me


async def test_me_requires_a_valid_token(client, settings):
    account = await create_account(client, "gina@example.com")
    me = await client.get("/api/v1/users/me", headers=account.headers)
    assert me.status_code == 200
    assert me.json()["email"] == "gina@example.com"
    assert me.json()["permissions"] == []

    missing = await client.get("/api/v1/users/me")
    assert missing.status_code == 401
    assert missing.headers["WWW-Authenticate"] == "Bearer"

    tampered = account.access_token[:-4] + (
        "AAAA" if not account.access_token.endswith("AAAA") else "BBBB"
    )
    assert (
        await client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {tampered}"})
    ).status_code == 401

    expired, _ = create_access_token(
        settings, uuid.UUID(account.id), [], now=datetime.now(UTC) - timedelta(hours=1)
    )
    response = await client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Token has expired"


async def test_token_for_deleted_user_is_rejected(client, settings):
    token, _ = create_access_token(settings, uuid.uuid4(), ["admin"])
    response = await client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


# ----------------------------------------------------------------- refresh


async def test_refresh_rotates_tokens(client):
    account = await create_account(client, "hank@example.com")
    response = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": account.refresh_token}
    )
    assert response.status_code == 200
    new = response.json()
    assert new["refresh_token"] != account.refresh_token
    me = await client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {new['access_token']}"}
    )
    assert me.status_code == 200


async def test_refresh_token_reuse_revokes_the_whole_session(client):
    """A stolen-and-replayed refresh token must kill the legitimate session too."""
    account = await create_account(client, "ivy@example.com")
    rotated = (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": account.refresh_token})
    ).json()

    replay = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": account.refresh_token}
    )
    assert replay.status_code == 401

    # The newest token of the family is now revoked as well.
    after = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": rotated["refresh_token"]}
    )
    assert after.status_code == 401


async def test_sessions_are_independent(client):
    """Reuse in one session (device) does not log out other sessions."""
    await register(client, "jack@example.com")
    laptop = (await login(client, "jack@example.com")).json()
    phone = (await login(client, "jack@example.com")).json()
    await client.post("/api/v1/auth/refresh", json={"refresh_token": laptop["refresh_token"]})
    await client.post("/api/v1/auth/refresh", json={"refresh_token": laptop["refresh_token"]})
    still_ok = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": phone["refresh_token"]}
    )
    assert still_ok.status_code == 200


async def test_refresh_rejects_unknown_and_malformed_tokens(client):
    unknown = await client.post("/api/v1/auth/refresh", json={"refresh_token": "x" * 64})
    assert unknown.status_code == 401
    assert unknown.json()["detail"] == "Invalid or expired refresh token"
    assert (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": "short"})
    ).status_code == 422


async def test_expired_refresh_token_is_rejected(client, app):
    from sqlalchemy import text

    account = await create_account(client, "kate@example.com")
    async with app.state.engine.begin() as conn:
        await conn.execute(
            text("UPDATE refresh_tokens SET expires_at = now() - interval '1 second'")
        )
    response = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": account.refresh_token}
    )
    assert response.status_code == 401


# ------------------------------------------------------------------ logout


async def test_logout_revokes_the_session_and_is_idempotent(client):
    account = await create_account(client, "liam@example.com")
    body = {"refresh_token": account.refresh_token}
    assert (await client.post("/api/v1/auth/logout", json=body)).status_code == 204
    assert (await client.post("/api/v1/auth/logout", json=body)).status_code == 204
    assert (await client.post("/api/v1/auth/refresh", json=body)).status_code == 401
    unknown = {"refresh_token": "y" * 64}
    assert (await client.post("/api/v1/auth/logout", json=unknown)).status_code == 204


# --------------------------------------------------------- change password


async def test_change_password_revokes_all_sessions(client):
    account = await create_account(client, "mia@example.com")
    new_password = "a-brand-new-passphrase"
    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": new_password},
        headers=account.headers,
    )
    assert response.status_code == 204
    refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": account.refresh_token}
    )
    assert refresh.status_code == 401
    assert (await login(client, "mia@example.com")).status_code == 401
    assert (await login(client, "mia@example.com", new_password)).status_code == 200


async def test_change_password_checks_current_and_rejects_reuse(client):
    account = await create_account(client, "noah@example.com")
    wrong = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "not-my-password", "new_password": "another-passphrase"},
        headers=account.headers,
    )
    assert wrong.status_code == 401
    same = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": PASSWORD},
        headers=account.headers,
    )
    assert same.status_code == 422
    anonymous = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": "another-passphrase"},
    )
    assert anonymous.status_code == 401
