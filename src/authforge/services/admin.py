"""Administrative use cases: user management and role/permission management."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from authforge.core.errors import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ValidationFailedError,
)
from authforge.domain.models import Permission, Role, User
from authforge.repositories import (
    PermissionRepository,
    RefreshTokenRepository,
    RoleRepository,
    UserRepository,
)

logger = logging.getLogger(__name__)


class UserService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.users = UserRepository(session)
        self.roles = RoleRepository(session)
        self.tokens = RefreshTokenRepository(session)

    async def list_users(
        self, *, limit: int, offset: int, is_active: bool | None, email: str | None
    ) -> tuple[Sequence[User], int]:
        return await self.users.search(
            limit=limit, offset=offset, is_active=is_active, email_contains=email
        )

    async def get(self, user_id: uuid.UUID) -> User:
        user = await self.users.get(user_id)
        if user is None:
            raise NotFoundError("User not found")
        return user

    async def update(
        self, actor: User, user_id: uuid.UUID, *, full_name: str | None, is_active: bool | None
    ) -> User:
        user = await self.get(user_id)
        if full_name is not None:
            user.full_name = full_name
        if is_active is not None and is_active != user.is_active:
            if user.id == actor.id:
                raise PermissionDeniedError("You cannot change your own active status")
            user.is_active = is_active
            if not is_active:
                await self.tokens.revoke_all_for_user(user.id, datetime.now(UTC))
            logger.info(
                "user_status_changed",
                extra={"user_id": str(user.id), "active": is_active, "actor": str(actor.id)},
            )
        await self.session.commit()
        return user

    async def set_roles(self, actor: User, user_id: uuid.UUID, role_names: list[str]) -> User:
        if user_id == actor.id:
            # Prevents an administrator from accidentally locking themselves out.
            raise PermissionDeniedError("You cannot change your own roles")
        user = await self.get(user_id)
        unique = sorted(set(role_names))
        roles = sorted(await self.roles.get_many_by_name(unique), key=lambda r: r.name)
        missing = set(unique) - {r.name for r in roles}
        if missing:
            raise ValidationFailedError(f"Unknown roles: {', '.join(sorted(missing))}")
        user.roles = roles
        await self.session.commit()
        logger.info(
            "user_roles_changed",
            extra={"user_id": str(user.id), "roles": unique, "actor": str(actor.id)},
        )
        return user


class RoleService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.roles = RoleRepository(session)
        self.permissions = PermissionRepository(session)

    async def list_roles(self) -> Sequence[Role]:
        return await self.roles.list_all()

    async def list_permissions(self) -> Sequence[Permission]:
        return await self.permissions.list_all()

    async def get(self, name: str) -> Role:
        role = await self.roles.get_by_name(name)
        if role is None:
            raise NotFoundError("Role not found")
        return role

    async def _resolve_permissions(self, codes: list[str]) -> list[Permission]:
        unique = sorted(set(codes))
        found = sorted(await self.permissions.get_many_by_code(unique), key=lambda p: p.code)
        missing = set(unique) - {p.code for p in found}
        if missing:
            raise ValidationFailedError(f"Unknown permissions: {', '.join(sorted(missing))}")
        return found

    async def create(self, name: str, description: str, permission_codes: list[str]) -> Role:
        if await self.roles.get_by_name(name) is not None:
            raise ConflictError("Role already exists")
        role = Role(
            name=name,
            description=description,
            permissions=await self._resolve_permissions(permission_codes),
        )
        self.roles.add(role)
        try:
            await self.session.commit()
        except IntegrityError as exc:
            await self.session.rollback()
            raise ConflictError("Role already exists") from exc
        return role

    async def update(
        self, name: str, description: str | None, permission_codes: list[str] | None
    ) -> Role:
        role = await self.get(name)
        if description is not None:
            role.description = description
        if permission_codes is not None:
            if role.is_system:
                raise PermissionDeniedError("Permissions of system roles cannot be changed")
            role.permissions = await self._resolve_permissions(permission_codes)
        await self.session.commit()
        return role

    async def delete(self, name: str) -> None:
        role = await self.get(name)
        if role.is_system:
            raise PermissionDeniedError("System roles cannot be deleted")
        await self.roles.delete(role)
        await self.session.commit()
