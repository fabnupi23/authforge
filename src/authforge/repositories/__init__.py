"""Data-access layer. The only package that builds SQL queries."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from authforge.domain.models import Permission, RefreshToken, Role, User


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get(self, user_id: uuid.UUID) -> User | None:
        return await self.session.get(User, user_id)

    async def get_by_email(self, email: str) -> User | None:
        result = await self.session.execute(select(User).where(User.email == email.lower()))
        return result.scalar_one_or_none()

    async def search(
        self,
        *,
        limit: int,
        offset: int,
        is_active: bool | None = None,
        email_contains: str | None = None,
    ) -> tuple[Sequence[User], int]:
        query = select(User)
        if is_active is not None:
            query = query.where(User.is_active.is_(is_active))
        if email_contains:
            escaped = email_contains.lower().replace("\\", "\\\\").replace("%", r"\%")
            escaped = escaped.replace("_", r"\_")
            query = query.where(User.email.like(f"%{escaped}%", escape="\\"))
        total = await self.session.scalar(select(func.count()).select_from(query.subquery()))
        rows = await self.session.scalars(
            query.order_by(User.created_at, User.id).limit(limit).offset(offset)
        )
        return rows.all(), int(total or 0)

    def add(self, user: User) -> None:
        self.session.add(user)


class RoleRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_by_name(self, name: str) -> Role | None:
        result = await self.session.execute(select(Role).where(Role.name == name))
        return result.scalar_one_or_none()

    async def get_many_by_name(self, names: Sequence[str]) -> list[Role]:
        result = await self.session.scalars(select(Role).where(Role.name.in_(names)))
        return list(result.all())

    async def list_all(self) -> Sequence[Role]:
        return (await self.session.scalars(select(Role).order_by(Role.name))).all()

    def add(self, role: Role) -> None:
        self.session.add(role)

    async def delete(self, role: Role) -> None:
        await self.session.delete(role)


class PermissionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def list_all(self) -> Sequence[Permission]:
        return (await self.session.scalars(select(Permission).order_by(Permission.code))).all()

    async def get_many_by_code(self, codes: Sequence[str]) -> list[Permission]:
        result = await self.session.scalars(select(Permission).where(Permission.code.in_(codes)))
        return list(result.all())


class RefreshTokenRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_by_hash(
        self, token_hash: str, *, for_update: bool = False
    ) -> RefreshToken | None:
        query = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        if for_update:
            # Serialises concurrent refreshes of the same token (prevents double rotation).
            query = query.with_for_update()
        result = await self.session.execute(query)
        return result.scalar_one_or_none()

    def add(self, token: RefreshToken) -> None:
        self.session.add(token)

    async def revoke_family(self, family_id: uuid.UUID, now: datetime) -> int:
        result = await self.session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        return int(getattr(result, "rowcount", 0) or 0)

    async def revoke_all_for_user(self, user_id: uuid.UUID, now: datetime) -> int:
        result = await self.session.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        return int(getattr(result, "rowcount", 0) or 0)
