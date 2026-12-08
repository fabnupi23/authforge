"""FastAPI dependencies: settings, DB session, services, current user and permission checks."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from authforge.core.config import Settings
from authforge.core.errors import AuthenticationError, PermissionDeniedError
from authforge.core.rate_limit import SlidingWindowRateLimiter
from authforge.core.security import decode_access_token
from authforge.domain.models import User
from authforge.domain.permissions import Perm
from authforge.repositories import UserRepository
from authforge.services.admin import RoleService, UserService
from authforge.services.auth import AuthService

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with factory() as session:
        yield session


def get_rate_limiter(request: Request) -> SlidingWindowRateLimiter:
    limiter: SlidingWindowRateLimiter = request.app.state.login_rate_limiter
    return limiter


SettingsDep = Annotated[Settings, Depends(get_settings)]
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def get_auth_service(
    session: SessionDep,
    settings: SettingsDep,
    limiter: Annotated[SlidingWindowRateLimiter, Depends(get_rate_limiter)],
) -> AuthService:
    return AuthService(session, settings, limiter)


def get_user_service(session: SessionDep) -> UserService:
    return UserService(session)


def get_role_service(session: SessionDep) -> RoleService:
    return RoleService(session)


async def get_current_user(
    session: SessionDep,
    settings: SettingsDep,
    token: Annotated[str | None, Depends(oauth2_scheme)],
) -> User:
    """Resolve the bearer token to an *active* user, loading roles fresh from the DB.

    Roles are not trusted from the token: a revoked role takes effect immediately.
    """
    if not token:
        raise AuthenticationError("Not authenticated")
    claims = decode_access_token(settings, token)
    user = await UserRepository(session).get(claims.subject)
    if user is None or not user.is_active:
        raise AuthenticationError("Invalid token")
    return user


CurrentUserDep = Annotated[User, Depends(get_current_user)]


def require_permission(*permissions: Perm) -> Callable[[User], Awaitable[User]]:
    """Dependency factory: the current user must hold *every* listed permission."""

    async def checker(user: CurrentUserDep) -> User:
        missing = [p for p in permissions if not user.has_permission(p)]
        if missing:
            raise PermissionDeniedError(f"Missing permission: {', '.join(missing)}")
        return user

    return checker


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
UserServiceDep = Annotated[UserService, Depends(get_user_service)]
RoleServiceDep = Annotated[RoleService, Depends(get_role_service)]
