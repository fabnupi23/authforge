# AuthForge

[![CI](https://github.com/fabnupi23/authforge/actions/workflows/ci.yml/badge.svg)](https://github.com/fabnupi23/authforge/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-async-009688)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%7C%2017-336791)
![License](https://img.shields.io/badge/license-MIT-green)

**AuthForge is a production-oriented authentication and authorization service built with
FastAPI and PostgreSQL.** It issues short-lived JWT access tokens and rotating refresh
tokens, detects refresh-token reuse, and enforces role-based access control (RBAC) with
permissions resolved from the database on every request.

It is designed as the identity component other services can delegate to: clients log
in once, and downstream APIs validate the access token and check permissions.

---

## Table of contents

1. [Objectives](#objectives)
2. [Features](#features)
3. [Architecture](#architecture)
4. [Technology stack](#technology-stack)
5. [Getting started](#getting-started)
6. [Configuration](#configuration)
7. [API overview](#api-overview)
8. [Demo](#demo)
9. [Database design](#database-design)
10. [Security](#security)
11. [Testing and quality](#testing-and-quality)
12. [Project structure](#project-structure)
13. [Roadmap](#roadmap)
14. [License](#license)

## Objectives

- Implement the authentication flows a real product needs (registration, login,
  session refresh, logout, password change), not just "issue a JWT".
- Apply current security practice: Argon2id, refresh-token rotation with reuse
  detection, pinned JWT algorithms, rate limiting and no user enumeration.
- Keep the code maintainable through a layered architecture, strict typing, migrations
  and an automated test suite that runs against a real PostgreSQL database.

## Features

| Area | What is implemented |
|------|---------------------|
| Accounts | Registration, profile (`/users/me`), password change with session revocation |
| Tokens | 15-minute JWT access tokens; 7-day opaque refresh tokens, single-use, rotated per refresh |
| Session security | Reuse of a rotated refresh token revokes the whole session family |
| RBAC | `admin`, `manager` and `user` system roles; custom roles with any permission set |
| Administration | Paginated and filterable user listing, (de)activation, role assignment |
| Abuse protection | Sliding-window login rate limiting (`429` + `Retry-After`) |
| Observability | JSON logs with request IDs, `/health` with a database check (`503` when the DB is down) |
| Operations | Alembic migrations with seed data, `create-admin` CLI, Docker image, docker compose, CI |

## Architecture

```mermaid
flowchart LR
    Client([Client / other services]) -->|HTTPS| API

    subgraph AuthForge
        API[FastAPI routers<br/>api/v1] --> DEP[Dependencies<br/>JWT validation · RBAC]
        DEP --> SVC[Services<br/>AuthService · UserService · RoleService]
        SVC --> REPO[Repositories<br/>SQLAlchemy async]
        SVC --> CORE[Core<br/>Argon2id · JWT · rate limiter]
    end

    REPO --> DB[(PostgreSQL)]
```

The service is layered so dependencies only point inwards:

- **Routers** translate HTTP into service calls.
- **Services** hold the business rules.
- **Repositories** hold the SQL.

Domain errors are mapped to HTTP responses in one place. The full design, including
the refresh-token rotation sequence diagram, is in
[docs/architecture.md](docs/architecture.md).

## Technology stack

| Concern | Technology |
|---------|------------|
| Language | Python 3.12 |
| Web framework | FastAPI, Uvicorn |
| Persistence | PostgreSQL 16/17, SQLAlchemy 2 (async) + asyncpg, Alembic |
| Validation and settings | Pydantic v2, pydantic-settings |
| Security | argon2-cffi (Argon2id), PyJWT |
| Testing | pytest, pytest-asyncio, httpx, pytest-cov |
| Quality | Ruff (lint + format), mypy (strict), pip-audit, pre-commit |
| Delivery | Docker (multi-stage, non-root), docker compose, GitHub Actions |

## Getting started

### Option A: Docker compose

```bash
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD and AUTHFORGE_JWT_SECRET to random values
docker compose up --build
```

The API is then available at <http://localhost:8000/docs>. Migrations run
automatically when the container starts.

Create the first administrator:

```bash
docker compose exec api authforge create-admin --email admin@example.com
```

### Option B: Local Python environment

Prerequisites: Python 3.12+ and PostgreSQL 16+.

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

cp .env.example .env                 # point AUTHFORGE_DATABASE_URL at your database
alembic upgrade head
authforge create-admin --email admin@example.com   # prompts for the password
uvicorn authforge.main:create_app --factory --reload
```

## Configuration

All settings are environment variables with the `AUTHFORGE_` prefix. They can also be
placed in a local `.env` file. See [.env.example](.env.example) for the full list.

| Variable | Default | Description |
|----------|---------|-------------|
| `AUTHFORGE_DATABASE_URL` | *required* | `postgresql+asyncpg://user:password@host:5432/db` |
| `AUTHFORGE_JWT_SECRET` | *required* | HMAC secret, at least 32 characters |
| `AUTHFORGE_ENVIRONMENT` | `development` | `development`, `test` or `production` |
| `AUTHFORGE_ACCESS_TOKEN_TTL_MINUTES` | `15` | Access-token lifetime (1–60) |
| `AUTHFORGE_REFRESH_TOKEN_TTL_DAYS` | `7` | Refresh-token lifetime (1–90) |
| `AUTHFORGE_LOGIN_RATE_LIMIT_ATTEMPTS` | `5` | Failed attempts allowed per window |
| `AUTHFORGE_LOGIN_RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit window |
| `AUTHFORGE_CORS_ORIGINS` | `[]` | JSON list of allowed browser origins |
| `AUTHFORGE_LOG_LEVEL` / `AUTHFORGE_LOG_JSON` | `INFO` / `true` | Logging |

Invalid configuration, such as a short JWT secret or a non-asyncpg URL, stops the
service at startup.

## API overview

| Method | Path | Access |
|--------|------|--------|
| POST | `/api/v1/auth/register` | public |
| POST | `/api/v1/auth/login` | public (OAuth2 password form) |
| POST | `/api/v1/auth/refresh` | refresh token |
| POST | `/api/v1/auth/logout` | refresh token |
| POST | `/api/v1/auth/change-password` | authenticated |
| GET | `/api/v1/users/me` | authenticated |
| GET | `/api/v1/users`, `/api/v1/users/{id}` | `users:read` |
| PATCH | `/api/v1/users/{id}`, PUT `/api/v1/users/{id}/roles` | `users:write` |
| GET | `/api/v1/roles`, `/api/v1/roles/{name}`, `/api/v1/permissions` | `roles:read` |
| POST / PATCH / DELETE | `/api/v1/roles[/{name}]` | `roles:write` |
| GET | `/health` | public |

Request and response details, error codes and curl examples are in
[docs/api.md](docs/api.md). Interactive documentation is served at `/docs` and `/redoc`.

## Demo

This output was captured from a local run with Uvicorn and PostgreSQL 17. Tokens are
truncated.

```console
$ curl -i http://localhost:8000/health
HTTP/1.1 200 OK
x-request-id: e70fda11ac974709a0c325fd76f8ba38
x-content-type-options: nosniff
{"status":"ok","database":"ok","version":"1.0.0"}

$ curl -X POST http://localhost:8000/api/v1/auth/register -H 'Content-Type: application/json' \
    -d '{"email":"smoke@example.com","password":"smoke-test-passphrase-1","full_name":"Smoke"}'
{"id":"97fcf1be-…","email":"smoke@example.com","full_name":"Smoke","is_active":true,
 "created_at":"2026-12-08T02:19:35.766936Z","roles":["user"]}

$ curl http://localhost:8000/api/v1/users/me -H "Authorization: Bearer eyJ…"
{"id":"97fcf1be-…","email":"smoke@example.com","full_name":"Smoke","is_active":true,
 "created_at":"2026-12-08T02:19:35.766936Z","roles":["user"],"permissions":[]}

$ curl http://localhost:8000/api/v1/users -H "Authorization: Bearer eyJ…"
{"detail":"Missing permission: users:read","code":"permission_denied"}
```

The server writes structured logs. They never contain passwords or tokens:

```json
{"ts": "2026-12-08T02:19:35.896641+00:00", "level": "INFO", "logger": "authforge.services.auth", "message": "login_succeeded", "request_id": "75c9b2710655447b865dfa31245ce545", "user_id": "97fcf1be-…"}
```

## Database design

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : "granted to"
    roles ||--o{ role_permissions : has
    permissions ||--o{ role_permissions : "granted by"
    users ||--o{ refresh_tokens : owns
```

- `refresh_tokens` stores only SHA-256 hashes, grouped in a `family_id` per login
  session.
- The initial migration seeds the permission catalogue and the system roles.
- The column-level model is in [docs/architecture.md](docs/architecture.md#database-design).

## Security

| Threat | Mitigation |
|--------|------------|
| Password database leak | Argon2id hashes, re-hashed when parameters change |
| User enumeration | Identical error for unknown email, wrong password and inactive account; dummy hash check equalises timing |
| Brute force | Sliding-window rate limit keyed by client IP + email |
| Stolen refresh token | Single-use rotation; replaying a rotated token revokes the whole session family |
| Token database leak | Refresh tokens stored as SHA-256 hashes only |
| JWT forgery or `alg=none` | Algorithm pinned on decode; issuer, audience, type and `jti` validated |
| Stale privileges | Permissions loaded from the database on every request, not trusted from the token |
| Admin lock-out | Admins cannot change their own roles or status; system roles are protected |
| Information leakage | Generic 500 responses, security headers, `no-store` on token responses |

See [docs/security.md](docs/security.md) for the full model and its known limitations.

## Testing and quality

The test suite has 63 tests:

- **Unit tests** cover hashing, JWT validation (including forged, expired, wrong
  audience/issuer and `alg=none` tokens), the rate limiter and settings validation.
- **Integration tests** cover every endpoint through the ASGI app against a real
  PostgreSQL database migrated with Alembic. This includes refresh-token reuse
  detection, RBAC denials, self-protection rules and the CLI.

```bash
# Requires AUTHFORGE_TEST_DATABASE_URL pointing at a database whose name ends in "_test".
pytest --cov
```

The last local run gave 63 passed with 96% line and branch coverage. CI fails if
coverage drops below 90%.

The CI pipeline ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs on every push
and pull request:

1. Ruff lint and format check, mypy strict, and the pip-audit dependency audit.
2. The test suite against PostgreSQL 16 and 17.
3. A Docker image build and a docker compose smoke test (register, login,
   authenticated call, non-root check).

## Project structure

```text
authforge/
├── src/authforge/
│   ├── api/                # HTTP layer: routers, schemas, auth/RBAC dependencies
│   │   └── v1/             # auth.py · users.py · roles.py
│   ├── services/           # Use cases: AuthService, UserService, RoleService
│   ├── repositories/       # SQL queries
│   ├── domain/             # ORM models and permission catalogue
│   ├── core/               # config, security, rate limiting, errors, logging
│   ├── db/                 # engine and session factory
│   ├── cli.py              # `authforge create-admin`
│   └── main.py             # application factory
├── migrations/             # Alembic (async) with seed data
├── tests/{unit,integration}/
├── docs/                   # architecture, API and security documentation
├── docker/entrypoint.sh    # migrate, then serve
├── Dockerfile · docker-compose.yml
└── .github/workflows/ci.yml
```

## Roadmap

- Redis-backed rate limiter for multi-replica deployments.
- Email verification and password reset via signed one-time links.
- Asymmetric signing (RS256/EdDSA) with a JWKS endpoint so other services can verify
  tokens without sharing a secret.
- TOTP-based multi-factor authentication.
- Audit log table for administrative actions.

## License

Released under the [MIT License](LICENSE).
