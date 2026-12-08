"""User administration and RBAC."""

from __future__ import annotations

from tests.conftest import Account, create_account, login

# ------------------------------------------------------------- permissions


async def test_regular_user_cannot_list_users(client):
    user = await create_account(client, "plain@example.com")
    response = await client.get("/api/v1/users", headers=user.headers)
    assert response.status_code == 403
    assert response.json() == {
        "detail": "Missing permission: users:read",
        "code": "permission_denied",
    }


async def test_manager_can_read_but_not_write(client, admin: Account):
    manager = await create_account(client, "manager@example.com", ["manager"], admin=admin)
    target = await create_account(client, "target@example.com")
    assert (await client.get("/api/v1/users", headers=manager.headers)).status_code == 200
    patch = await client.patch(
        f"/api/v1/users/{target.id}", json={"is_active": False}, headers=manager.headers
    )
    assert patch.status_code == 403


async def test_role_changes_take_effect_immediately(client, admin: Account):
    """Permissions are loaded from the DB on every request, not trusted from the JWT."""
    manager = await create_account(client, "temp-manager@example.com", ["manager"], admin=admin)
    assert (await client.get("/api/v1/users", headers=manager.headers)).status_code == 200
    await client.put(
        f"/api/v1/users/{manager.id}/roles", json={"roles": ["user"]}, headers=admin.headers
    )
    assert (await client.get("/api/v1/users", headers=manager.headers)).status_code == 403


# ------------------------------------------------------------------- users


async def test_list_users_paginates_and_filters(client, admin: Account):
    for i in range(3):
        await create_account(client, f"member{i}@example.com")
    page = (await client.get("/api/v1/users?limit=2&offset=0", headers=admin.headers)).json()
    assert page["total"] == 4  # 3 members + admin
    assert len(page["items"]) == 2
    assert (page["limit"], page["offset"]) == (2, 0)

    filtered = (
        await client.get("/api/v1/users", params={"email": "member1"}, headers=admin.headers)
    ).json()
    assert [u["email"] for u in filtered["items"]] == ["member1@example.com"]

    wildcard = (
        await client.get("/api/v1/users", params={"email": "%"}, headers=admin.headers)
    ).json()
    assert wildcard["total"] == 0  # LIKE wildcards are escaped

    assert (await client.get("/api/v1/users?limit=0", headers=admin.headers)).status_code == 422
    assert (await client.get("/api/v1/users?limit=101", headers=admin.headers)).status_code == 422


async def test_get_user_and_404(client, admin: Account):
    member = await create_account(client, "lookup@example.com")
    response = await client.get(f"/api/v1/users/{member.id}", headers=admin.headers)
    assert response.json()["email"] == "lookup@example.com"
    missing = await client.get(
        "/api/v1/users/00000000-0000-0000-0000-000000000000", headers=admin.headers
    )
    assert missing.status_code == 404
    assert (await client.get("/api/v1/users/not-a-uuid", headers=admin.headers)).status_code == 422


async def test_deactivation_blocks_login_tokens_and_sessions(client, admin: Account):
    member = await create_account(client, "leaver@example.com")
    response = await client.patch(
        f"/api/v1/users/{member.id}",
        json={"is_active": False, "full_name": "Former Member"},
        headers=admin.headers,
    )
    assert response.status_code == 200
    assert response.json()["is_active"] is False
    assert response.json()["full_name"] == "Former Member"

    assert (await client.get("/api/v1/users/me", headers=member.headers)).status_code == 401
    assert (
        await client.post("/api/v1/auth/refresh", json={"refresh_token": member.refresh_token})
    ).status_code == 401
    assert (await login(client, "leaver@example.com")).status_code == 401

    reactivated = await client.patch(
        f"/api/v1/users/{member.id}", json={"is_active": True}, headers=admin.headers
    )
    assert reactivated.json()["is_active"] is True
    assert (await login(client, "leaver@example.com")).status_code == 200


async def test_admin_cannot_deactivate_or_demote_themselves(client, admin: Account):
    deactivate = await client.patch(
        f"/api/v1/users/{admin.id}", json={"is_active": False}, headers=admin.headers
    )
    assert deactivate.status_code == 403
    demote = await client.put(
        f"/api/v1/users/{admin.id}/roles", json={"roles": ["user"]}, headers=admin.headers
    )
    assert demote.status_code == 403


async def test_assigning_unknown_or_invalid_roles(client, admin: Account):
    member = await create_account(client, "roles@example.com")
    unknown = await client.put(
        f"/api/v1/users/{member.id}/roles", json={"roles": ["ghost"]}, headers=admin.headers
    )
    assert unknown.status_code == 422
    assert unknown.json()["detail"] == "Unknown roles: ghost"
    invalid = await client.put(
        f"/api/v1/users/{member.id}/roles", json={"roles": ["Bad Name!"]}, headers=admin.headers
    )
    assert invalid.status_code == 422


# ------------------------------------------------------------------- roles


async def test_system_roles_and_permission_catalogue(client, admin: Account):
    roles = {
        r["name"]: r for r in (await client.get("/api/v1/roles", headers=admin.headers)).json()
    }
    assert set(roles) == {"admin", "manager", "user"}
    assert roles["admin"]["permissions"] == [
        "roles:read",
        "roles:write",
        "users:read",
        "users:write",
    ]
    assert all(r["is_system"] for r in roles.values())
    perms = (await client.get("/api/v1/permissions", headers=admin.headers)).json()
    assert [p["code"] for p in perms] == ["roles:read", "roles:write", "users:read", "users:write"]


async def test_custom_role_lifecycle_grants_permissions(client, admin: Account):
    created = await client.post(
        "/api/v1/roles",
        json={"name": "auditor", "description": "Reads users", "permissions": ["users:read"]},
        headers=admin.headers,
    )
    assert created.status_code == 201
    assert created.json() == {
        "name": "auditor",
        "description": "Reads users",
        "is_system": False,
        "permissions": ["users:read"],
    }
    auditor = await create_account(client, "auditor@example.com", ["auditor"], admin=admin)
    assert (await client.get("/api/v1/users", headers=auditor.headers)).status_code == 200
    assert (await client.get("/api/v1/roles", headers=auditor.headers)).status_code == 403

    updated = await client.patch(
        "/api/v1/roles/auditor",
        json={"permissions": ["users:read", "roles:read"], "description": "Reads more"},
        headers=admin.headers,
    )
    assert updated.json()["permissions"] == ["roles:read", "users:read"]
    assert (await client.get("/api/v1/roles", headers=auditor.headers)).status_code == 200

    assert (await client.delete("/api/v1/roles/auditor", headers=admin.headers)).status_code == 204
    assert (await client.get("/api/v1/roles/auditor", headers=admin.headers)).status_code == 404
    # The role was removed from the user as well (ON DELETE CASCADE).
    assert (await client.get("/api/v1/users", headers=auditor.headers)).status_code == 403


async def test_role_validation_and_conflicts(client, admin: Account):
    body = {"name": "support", "permissions": []}
    assert (await client.post("/api/v1/roles", json=body, headers=admin.headers)).status_code == 201
    assert (await client.post("/api/v1/roles", json=body, headers=admin.headers)).status_code == 409
    unknown = await client.post(
        "/api/v1/roles", json={"name": "x-role", "permissions": ["db:drop"]}, headers=admin.headers
    )
    assert unknown.status_code == 422
    bad_name = await client.post("/api/v1/roles", json={"name": "Admin!"}, headers=admin.headers)
    assert bad_name.status_code == 422
    missing = await client.patch(
        "/api/v1/roles/nothing", json={"description": "x"}, headers=admin.headers
    )
    assert missing.status_code == 404


async def test_system_roles_are_protected(client, admin: Account):
    change = await client.patch(
        "/api/v1/roles/manager", json={"permissions": ["users:write"]}, headers=admin.headers
    )
    assert change.status_code == 403
    assert (await client.delete("/api/v1/roles/admin", headers=admin.headers)).status_code == 403
    describe = await client.patch(
        "/api/v1/roles/manager", json={"description": "Support staff"}, headers=admin.headers
    )
    assert describe.status_code == 200
    # restore for other tests
    await client.patch(
        "/api/v1/roles/manager",
        json={"description": "Read-only access to users and roles"},
        headers=admin.headers,
    )
