# Security model

## Passwords

- Hashed with **Argon2id** (`argon2-cffi` defaults). Hashes are upgraded transparently
  on the next successful login when the parameters change.
- Policy: 12–128 characters, not blank, at least 4 distinct characters.
- When an email is unknown, the service still runs a full Argon2 verification against a
  dummy hash, so response time does not reveal which emails are registered.
- Login failures always return the same message: `Invalid email or password`
  (unknown email, wrong password and inactive account are indistinguishable).

## Access tokens (JWT)

- HS256 by default (HS384/HS512 configurable), secret of at least 32 characters, read
  from `AUTHFORGE_JWT_SECRET`.
- Claims: `sub`, `jti`, `type=access`, `roles`, `iss`, `aud`, `iat`, `nbf`, `exp`.
- Decoding pins the algorithm list, which blocks `alg=none` and algorithm-confusion
  attacks. It requires `exp`, `iat`, `sub`, `jti` and `type`, and checks issuer and
  audience.
- **The `roles` claim is informational only.** Authorization always uses the
  permissions loaded from the database for the current request, so revoking a role or
  deactivating a user takes effect immediately.

## Refresh tokens

- These are opaque random tokens (`secrets.token_urlsafe(48)`), not JWTs.
- Only their SHA-256 hash is stored, so a database leak does not yield usable tokens.
- Each token can be used once. Every refresh rotates the token within a *family* (one
  family per login session).
- **Reuse detection:** presenting an already-rotated token revokes the entire family.
- Logout revokes the family. Changing the password or being deactivated revokes every
  family the user has.

## Authorization (RBAC)

| Role | Permissions |
|------|-------------|
| `admin` | `users:read`, `users:write`, `roles:read`, `roles:write` |
| `manager` | `users:read`, `roles:read` |
| `user` | none (self-service endpoints only) |

- System roles cannot be deleted and their permission sets cannot be changed.
- Administrators cannot change their own roles or active status, which prevents
  accidental lock-out.

## Abuse protection

- Login attempts are limited per `IP + email` with a sliding window (5 attempts / 60 s
  by default). Exceeding the limit returns `429` with a `Retry-After` header.
- The limiter is in-memory; see the limitations in [architecture.md](architecture.md).
- Behind a reverse proxy, set `FORWARDED_ALLOW_IPS` so the real client IP is used.

## HTTP hardening

- Response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`.
- Token responses carry `Cache-Control: no-store`.
- CORS is disabled unless `AUTHFORGE_CORS_ORIGINS` is set.
- Unhandled exceptions return a generic `500 internal_error`. Details go only to the
  server log, correlated by `X-Request-ID`.
- Passwords and tokens are never logged.
- HSTS and TLS termination are expected at the reverse proxy or load balancer.

## Operations

- All secrets come from environment variables. `.env` is git-ignored, and
  `.env.example` contains placeholders only.
- The container runs as a non-root user.
- CI runs `pip-audit` against the dependency tree.

## Reporting a vulnerability

Please do not open a public issue. Contact the maintainer through the GitHub profile
instead.
