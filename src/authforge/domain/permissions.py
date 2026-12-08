"""Built-in permission catalogue and system roles (seeded by the initial migration)."""

from __future__ import annotations

from enum import StrEnum


class Perm(StrEnum):
    USERS_READ = "users:read"
    USERS_WRITE = "users:write"
    ROLES_READ = "roles:read"
    ROLES_WRITE = "roles:write"


PERMISSION_DESCRIPTIONS: dict[Perm, str] = {
    Perm.USERS_READ: "List and view user accounts",
    Perm.USERS_WRITE: "Activate/deactivate users and assign roles",
    Perm.ROLES_READ: "List roles and permissions",
    Perm.ROLES_WRITE: "Create, update and delete roles",
}

DEFAULT_ROLE = "user"

SYSTEM_ROLES: dict[str, tuple[str, list[Perm]]] = {
    "admin": ("Full administrative access", list(Perm)),
    "manager": ("Read-only access to users and roles", [Perm.USERS_READ, Perm.ROLES_READ]),
    DEFAULT_ROLE: ("Standard authenticated user", []),
}
