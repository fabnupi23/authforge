"""/api/v1/users — current user and user administration."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from authforge.api.dependencies import CurrentUserDep, UserServiceDep, require_permission
from authforge.api.schemas import (
    CurrentUser,
    ErrorResponse,
    Page,
    RoleAssignment,
    UserRead,
    UserUpdate,
)
from authforge.domain.models import User
from authforge.domain.permissions import Perm

router = APIRouter(prefix="/users", tags=["Users"])

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Not authenticated"},
    403: {"model": ErrorResponse, "description": "Missing permission"},
    404: {"model": ErrorResponse, "description": "User not found"},
}

CanReadUsers = Annotated[User, Depends(require_permission(Perm.USERS_READ))]
CanWriteUsers = Annotated[User, Depends(require_permission(Perm.USERS_WRITE))]


@router.get("/me", response_model=CurrentUser, summary="The authenticated user")
async def me(user: CurrentUserDep) -> CurrentUser:
    return CurrentUser.model_validate(user)


@router.get("", response_model=Page[UserRead], responses=_ERRORS, summary="List users")
async def list_users(
    _: CanReadUsers,
    service: UserServiceDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
    is_active: bool | None = None,
    email: Annotated[str | None, Query(max_length=320, description="Substring match")] = None,
) -> Page[UserRead]:
    users, total = await service.list_users(
        limit=limit, offset=offset, is_active=is_active, email=email
    )
    return Page[UserRead](
        items=[UserRead.model_validate(u) for u in users], total=total, limit=limit, offset=offset
    )


@router.get("/{user_id}", response_model=UserRead, responses=_ERRORS, summary="Get a user")
async def get_user(user_id: uuid.UUID, _: CanReadUsers, service: UserServiceDep) -> UserRead:
    return UserRead.model_validate(await service.get(user_id))


@router.patch(
    "/{user_id}",
    response_model=UserRead,
    responses=_ERRORS,
    summary="Update name or (de)activate a user; deactivation revokes all sessions",
)
async def update_user(
    user_id: uuid.UUID, body: UserUpdate, actor: CanWriteUsers, service: UserServiceDep
) -> UserRead:
    user = await service.update(actor, user_id, full_name=body.full_name, is_active=body.is_active)
    return UserRead.model_validate(user)


@router.put(
    "/{user_id}/roles",
    response_model=UserRead,
    responses={**_ERRORS, 422: {"model": ErrorResponse, "description": "Unknown role"}},
    summary="Replace the roles of a user",
)
async def set_user_roles(
    user_id: uuid.UUID, body: RoleAssignment, actor: CanWriteUsers, service: UserServiceDep
) -> UserRead:
    return UserRead.model_validate(await service.set_roles(actor, user_id, body.roles))
