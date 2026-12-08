"""Request and response models (the public API contract)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, field_validator

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128

Password = Annotated[
    str,
    Field(
        min_length=PASSWORD_MIN_LENGTH,
        max_length=PASSWORD_MAX_LENGTH,
        description=f"{PASSWORD_MIN_LENGTH}-{PASSWORD_MAX_LENGTH} characters (NIST SP 800-63B)",
        json_schema_extra={"format": "password", "writeOnly": True},
    ),
]
RoleName = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{1,49}$", strip_whitespace=True)
]
FullName = Annotated[str, StringConstraints(max_length=120, strip_whitespace=True)]


def _validate_password(value: str) -> str:
    if not value.strip():
        raise ValueError("Password cannot be blank")
    if len(set(value)) < 4:
        raise ValueError("Password is too repetitive")
    return value


class ErrorResponse(BaseModel):
    detail: str
    code: str


# ------------------------------------------------------------------------- auth


class RegisterRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "email": "ada@example.com",
                    "password": "correct-horse-battery",
                    "full_name": "Ada Lovelace",
                }
            ]
        }
    )

    email: EmailStr
    password: Password
    full_name: FullName = ""

    _check_password = field_validator("password")(_validate_password)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - OAuth2 token type, not a secret
    expires_in: int = Field(description="Access-token lifetime in seconds")


class RefreshRequest(BaseModel):
    refresh_token: Annotated[str, StringConstraints(min_length=20, max_length=512)]


class ChangePasswordRequest(BaseModel):
    current_password: Annotated[str, StringConstraints(max_length=PASSWORD_MAX_LENGTH)]
    new_password: Password

    _check_password = field_validator("new_password")(_validate_password)


# ------------------------------------------------------------------------ users


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    created_at: datetime
    roles: list[str] = Field(validation_alias="role_names")


class CurrentUser(UserRead):
    permissions: list[str] = Field(validation_alias="permission_codes")


class UserUpdate(BaseModel):
    full_name: FullName | None = None
    is_active: bool | None = None


class RoleAssignment(BaseModel):
    roles: list[RoleName] = Field(max_length=20)


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


# ------------------------------------------------------------------------ roles


class PermissionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    code: str
    description: str


class RoleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    description: str
    is_system: bool
    permissions: list[str] = Field(validation_alias="permission_codes")


class RoleCreate(BaseModel):
    name: RoleName
    description: Annotated[str, StringConstraints(max_length=255)] = ""
    permissions: list[str] = Field(default_factory=list, max_length=50)


class RoleUpdate(BaseModel):
    description: Annotated[str, StringConstraints(max_length=255)] | None = None
    permissions: list[str] | None = Field(default=None, max_length=50)


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: Literal["ok", "unavailable"]
    version: str
