"""Authentication use cases: register, login, refresh rotation, logout, password change."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from authforge.core import security
from authforge.core.config import Settings
from authforge.core.errors import AuthenticationError, ConflictError, ValidationFailedError
from authforge.core.rate_limit import SlidingWindowRateLimiter
from authforge.domain.models import RefreshToken, User
from authforge.domain.permissions import DEFAULT_ROLE
from authforge.repositories import RefreshTokenRepository, RoleRepository, UserRepository

logger = logging.getLogger(__name__)

# One generic message for every credential failure: never reveal which part was wrong.
INVALID_CREDENTIALS = "Invalid email or password"
INVALID_REFRESH = "Invalid or expired refresh token"


@dataclass(frozen=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    expires_in: int


class AuthService:
    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        rate_limiter: SlidingWindowRateLimiter,
    ) -> None:
        self.session = session
        self.settings = settings
        self.rate_limiter = rate_limiter
        self.users = UserRepository(session)
        self.roles = RoleRepository(session)
        self.tokens = RefreshTokenRepository(session)

    # ------------------------------------------------------------------ register

    async def register(self, email: str, password: str, full_name: str = "") -> User:
        email = email.lower()
        if await self.users.get_by_email(email) is not None:
            raise ConflictError("Email is already registered")
        default_role = await self.roles.get_by_name(DEFAULT_ROLE)
        user = User(
            email=email,
            hashed_password=security.hash_password(password),
            full_name=full_name,
            roles=[default_role] if default_role else [],
        )
        self.users.add(user)
        try:
            await self.session.commit()
        except IntegrityError as exc:  # concurrent registration with the same email
            await self.session.rollback()
            raise ConflictError("Email is already registered") from exc
        logger.info("user_registered", extra={"user_id": str(user.id)})
        return user

    # --------------------------------------------------------------------- login

    async def login(self, email: str, password: str, client_ip: str) -> IssuedTokens:
        email = email.lower()
        limiter_key = f"{client_ip}|{email}"
        self.rate_limiter.check(limiter_key)

        user = await self.users.get_by_email(email)
        if user is None:
            security.burn_password_check(password)
            self.rate_limiter.hit(limiter_key)
            raise AuthenticationError(INVALID_CREDENTIALS)
        if not security.verify_password(password, user.hashed_password) or not user.is_active:
            self.rate_limiter.hit(limiter_key)
            logger.warning("login_failed", extra={"user_id": str(user.id)})
            raise AuthenticationError(INVALID_CREDENTIALS)

        self.rate_limiter.reset(limiter_key)
        if security.password_needs_rehash(user.hashed_password):
            user.hashed_password = security.hash_password(password)
        pair = self._issue_tokens(user, family_id=uuid.uuid4())
        await self.session.commit()
        logger.info("login_succeeded", extra={"user_id": str(user.id)})
        return pair

    # ------------------------------------------------------------------- refresh

    async def refresh(self, raw_token: str) -> IssuedTokens:
        """Rotate a refresh token. Re-using an already rotated token revokes the family."""
        now = datetime.now(UTC)
        stored = await self.tokens.get_by_hash(
            security.hash_refresh_token(raw_token), for_update=True
        )
        if stored is None:
            raise AuthenticationError(INVALID_REFRESH)

        if stored.is_revoked:
            revoked = await self.tokens.revoke_family(stored.family_id, now)
            await self.session.commit()
            logger.warning(
                "refresh_token_reuse_detected",
                extra={"user_id": str(stored.user_id), "revoked_tokens": revoked},
            )
            raise AuthenticationError(INVALID_REFRESH)

        user = await self.users.get(stored.user_id)
        if stored.is_expired(now) or user is None or not user.is_active:
            await self.tokens.revoke_family(stored.family_id, now)
            await self.session.commit()
            raise AuthenticationError(INVALID_REFRESH)

        stored.revoked_at = now
        pair, new_token = self._issue_tokens_with_record(user, stored.family_id, now)
        stored.replaced_by_id = new_token.id
        await self.session.commit()
        return pair

    # -------------------------------------------------------------------- logout

    async def logout(self, raw_token: str) -> None:
        """Revoke the whole session (token family). Idempotent."""
        stored = await self.tokens.get_by_hash(security.hash_refresh_token(raw_token))
        if stored is not None:
            await self.tokens.revoke_family(stored.family_id, datetime.now(UTC))
            await self.session.commit()

    # ----------------------------------------------------------- change password

    async def change_password(self, user: User, current_password: str, new_password: str) -> None:
        if not security.verify_password(current_password, user.hashed_password):
            raise AuthenticationError("Current password is incorrect")
        if security.verify_password(new_password, user.hashed_password):
            raise ValidationFailedError("New password must differ from the current one")
        user.hashed_password = security.hash_password(new_password)
        await self.tokens.revoke_all_for_user(user.id, datetime.now(UTC))
        await self.session.commit()
        logger.info("password_changed", extra={"user_id": str(user.id)})

    # ------------------------------------------------------------------- helpers

    def _issue_tokens(self, user: User, family_id: uuid.UUID) -> IssuedTokens:
        pair, _ = self._issue_tokens_with_record(user, family_id, datetime.now(UTC))
        return pair

    def _issue_tokens_with_record(
        self, user: User, family_id: uuid.UUID, now: datetime
    ) -> tuple[IssuedTokens, RefreshToken]:
        access_token, expires_in = security.create_access_token(
            self.settings, user.id, user.role_names, now=now
        )
        raw_refresh = security.generate_refresh_token()
        record = RefreshToken(
            id=uuid.uuid4(),
            user_id=user.id,
            token_hash=security.hash_refresh_token(raw_refresh),
            family_id=family_id,
            created_at=now,
            expires_at=now + timedelta(days=self.settings.refresh_token_ttl_days),
        )
        self.tokens.add(record)
        return (
            IssuedTokens(access_token, raw_refresh, expires_in),
            record,
        )
