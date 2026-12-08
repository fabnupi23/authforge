"""Password hashing (Argon2id), JWT access tokens and opaque refresh tokens."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from authforge.core.config import Settings
from authforge.core.errors import AuthenticationError

_hasher = PasswordHasher()  # Argon2id with the library's OWASP-aligned defaults

# Pre-computed hash used to equalise timing when the user does not exist,
# so response time does not reveal whether an email is registered.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return _hasher.verify(hashed, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(hashed: str) -> bool:
    return _hasher.check_needs_rehash(hashed)


def burn_password_check(password: str) -> None:
    """Spend the same time as a real verification (user-not-found path)."""
    verify_password(password, _DUMMY_HASH)


# ------------------------------------------------------------------ access tokens


@dataclass(frozen=True)
class AccessTokenClaims:
    subject: uuid.UUID
    token_id: str
    roles: list[str]
    expires_at: datetime


def create_access_token(
    settings: Settings, user_id: uuid.UUID, roles: list[str], now: datetime | None = None
) -> tuple[str, int]:
    """Return ``(jwt, expires_in_seconds)``."""
    issued_at = now or datetime.now(UTC)
    ttl = timedelta(minutes=settings.access_token_ttl_minutes)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "jti": uuid.uuid4().hex,
        "type": "access",
        "roles": roles,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + ttl,
    }
    token = jwt.encode(
        payload, settings.jwt_secret.get_secret_value(), algorithm=settings.jwt_algorithm
    )
    return token, int(ttl.total_seconds())


def decode_access_token(settings: Settings, token: str) -> AccessTokenClaims:
    """Validate signature, expiry, issuer, audience and token type."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[settings.jwt_algorithm],  # never trust the header's alg
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "jti", "type"]},
        )
        if payload.get("type") != "access":
            raise AuthenticationError("Invalid token type")
        return AccessTokenClaims(
            subject=uuid.UUID(payload["sub"]),
            token_id=payload["jti"],
            roles=list(payload.get("roles", [])),
            expires_at=datetime.fromtimestamp(payload["exp"], tz=UTC),
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Token has expired") from exc
    except (jwt.InvalidTokenError, ValueError, KeyError) as exc:
        raise AuthenticationError("Invalid token") from exc


# ----------------------------------------------------------------- refresh tokens


def generate_refresh_token() -> str:
    """Opaque, high-entropy token. Only its SHA-256 digest is stored."""
    return secrets.token_urlsafe(48)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
