# API reference

The interactive OpenAPI documentation is served by the running service:

- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- Schema: `http://localhost:8000/openapi.json`

All endpoints except `/health` are versioned under `/api/v1`. Authenticated endpoints
expect `Authorization: Bearer <access_token>`.

## Endpoints

### Authentication

| Method | Path | Auth | Description | Success |
|--------|------|------|-------------|---------|
| POST | `/auth/register` | — | Create an account; it receives the `user` role | 201 `UserRead` |
| POST | `/auth/login` | — | OAuth2 password form (`username` = email, `password`) | 200 `TokenPair` |
| POST | `/auth/refresh` | — | Exchange a refresh token for a new pair (single use) | 200 `TokenPair` |
| POST | `/auth/logout` | — | Revoke the session that owns the refresh token (idempotent) | 204 |
| POST | `/auth/change-password` | Bearer | Change your password; revokes every session | 204 |

### Users

| Method | Path | Permission | Description |
|--------|------|------------|-------------|
| GET | `/users/me` | any authenticated user | Your profile, roles and effective permissions |
| GET | `/users` | `users:read` | Paginated list. Query: `limit` (1–100, default 20), `offset`, `is_active`, `email` (substring) |
| GET | `/users/{user_id}` | `users:read` | One user |
| PATCH | `/users/{user_id}` | `users:write` | Update `full_name` and/or `is_active` (deactivation revokes sessions) |
| PUT | `/users/{user_id}/roles` | `users:write` | Replace the user's roles: `{"roles": ["manager"]}` |

### Roles and permissions

| Method | Path | Permission | Description |
|--------|------|------------|-------------|
| GET | `/permissions` | `roles:read` | Permission catalogue |
| GET | `/roles` | `roles:read` | All roles and their permissions |
| GET | `/roles/{name}` | `roles:read` | One role |
| POST | `/roles` | `roles:write` | Create a custom role |
| PATCH | `/roles/{name}` | `roles:write` | Change the description or permissions (system roles: description only) |
| DELETE | `/roles/{name}` | `roles:write` | Delete a custom role |

### Health

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | `200 {"status":"ok","database":"ok"}`, or `503` with `"database":"unavailable"` |

## Errors

Every error has the same shape:

```json
{ "detail": "Invalid email or password", "code": "authentication_failed" }
```

| Status | `code` | When |
|--------|--------|------|
| 401 | `authentication_failed` | Missing/invalid/expired token, bad credentials, invalid refresh token (`WWW-Authenticate: Bearer`) |
| 403 | `permission_denied` | Missing permission, protected system role, self-modification |
| 404 | `not_found` | Unknown user or role |
| 409 | `conflict` | Email or role name already exists |
| 422 | `validation_failed` / FastAPI validation | Weak password, unknown role/permission, malformed body |
| 429 | `rate_limited` | Too many login attempts (`Retry-After` header) |
| 500 | `internal_error` | Unexpected error; details are logged server-side only |

## Example session

```bash
# Register
curl -X POST http://localhost:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery","full_name":"Ada"}'

# Log in (OAuth2 password form)
curl -X POST http://localhost:8000/api/v1/auth/login \
  -d 'username=ada@example.com&password=correct-horse-battery'
# → {"access_token":"eyJ…","refresh_token":"…","token_type":"bearer","expires_in":900}

# Call a protected endpoint
curl http://localhost:8000/api/v1/users/me -H "Authorization: Bearer $ACCESS_TOKEN"

# Rotate the refresh token
curl -X POST http://localhost:8000/api/v1/auth/refresh \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$REFRESH_TOKEN\"}"
```
