"""/api/v1/roles and /api/v1/permissions — RBAC administration."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, status

from authforge.api.dependencies import RoleServiceDep, require_permission
from authforge.api.schemas import ErrorResponse, PermissionRead, RoleCreate, RoleRead, RoleUpdate
from authforge.domain.models import User
from authforge.domain.permissions import Perm

router = APIRouter(tags=["Roles & permissions"])

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Not authenticated"},
    403: {"model": ErrorResponse, "description": "Missing permission or system role"},
    404: {"model": ErrorResponse, "description": "Role not found"},
}

CanReadRoles = Annotated[User, Depends(require_permission(Perm.ROLES_READ))]
CanWriteRoles = Annotated[User, Depends(require_permission(Perm.ROLES_WRITE))]
RoleNamePath = Annotated[str, Path(pattern=r"^[a-z][a-z0-9_-]{1,49}$")]


@router.get("/permissions", response_model=list[PermissionRead], responses=_ERRORS)
async def list_permissions(_: CanReadRoles, service: RoleServiceDep) -> list[PermissionRead]:
    return [PermissionRead.model_validate(p) for p in await service.list_permissions()]


@router.get("/roles", response_model=list[RoleRead], responses=_ERRORS)
async def list_roles(_: CanReadRoles, service: RoleServiceDep) -> list[RoleRead]:
    return [RoleRead.model_validate(r) for r in await service.list_roles()]


@router.get("/roles/{name}", response_model=RoleRead, responses=_ERRORS)
async def get_role(name: RoleNamePath, _: CanReadRoles, service: RoleServiceDep) -> RoleRead:
    return RoleRead.model_validate(await service.get(name))


@router.post(
    "/roles",
    response_model=RoleRead,
    status_code=status.HTTP_201_CREATED,
    responses={**_ERRORS, 409: {"model": ErrorResponse, "description": "Role already exists"}},
)
async def create_role(body: RoleCreate, _: CanWriteRoles, service: RoleServiceDep) -> RoleRead:
    role = await service.create(body.name, body.description, body.permissions)
    return RoleRead.model_validate(role)


@router.patch("/roles/{name}", response_model=RoleRead, responses=_ERRORS)
async def update_role(
    name: RoleNamePath, body: RoleUpdate, _: CanWriteRoles, service: RoleServiceDep
) -> RoleRead:
    return RoleRead.model_validate(await service.update(name, body.description, body.permissions))


@router.delete("/roles/{name}", status_code=status.HTTP_204_NO_CONTENT, responses=_ERRORS)
async def delete_role(name: RoleNamePath, _: CanWriteRoles, service: RoleServiceDep) -> None:
    await service.delete(name)
