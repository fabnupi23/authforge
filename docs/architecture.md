# Architecture

AuthForge is a single FastAPI service backed by PostgreSQL. The code follows a layered
(clean-architecture-style) structure where dependencies only point inwards.

```mermaid
flowchart TB
    subgraph HTTP["api/ — HTTP layer"]
        R1[v1/auth.py] & R2[v1/users.py] & R3[v1/roles.py]
        DEP[dependencies.py<br/>auth · RBAC · DI]
        SCH[schemas.py<br/>Pydantic I/O models]
    end
    subgraph SVC["services/ — use cases"]
        AS[AuthService]
        US[UserService]
        RS[RoleService]
    end
    subgraph REPO["repositories/ — persistence"]
        UR[UserRepository] & RR[RoleRepository] & PR[PermissionRepository] & TR[RefreshTokenRepository]
    end
    subgraph CORE["core/ — cross-cutting"]
        SEC[security.py<br/>Argon2id · JWT · token hashing]
        CFG[config.py]
        RL[rate_limit.py]
        ERR[errors.py]
        LOG[logging.py]
    end
    DOM[domain/<br/>ORM models · permission catalogue]
    DB[(PostgreSQL)]

    R1 & R2 & R3 --> DEP --> SVC
    SVC --> REPO --> DB
    SVC --> SEC & RL & ERR
    REPO --> DOM
    SVC --> DOM
```

| Layer | Responsibility | May import |
|-------|----------------|------------|
| `api/` | HTTP routing, request/response schemas, authentication and permission dependencies | services, core, domain |
| `services/` | Business rules (token rotation, reuse detection, self-protection rules, role invariants) | repositories, core, domain |
| `repositories/` | All SQL queries | domain |
| `core/` | Settings, cryptography, rate limiting, error types, logging | — |
| `domain/` | SQLAlchemy models and the permission catalogue | — |

Services raise domain errors (`core/errors.py`); a single exception handler in `main.py`
maps them to HTTP status codes and a uniform `{"detail", "code"}` body. Services never
import from `api/`.

## Application lifecycle

`create_app(settings)` is an application factory. Its lifespan creates the async engine,
the session factory and the login rate limiter, and stores them on `app.state`, so tests
can build isolated app instances with their own settings.

## Database design

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : "granted to"
    roles ||--o{ role_permissions : has
    permissions ||--o{ role_permissions : "granted by"
    users ||--o{ refresh_tokens : owns

    users {
        uuid id PK
        string email UK
        string hashed_password
        string full_name
        bool is_active
        timestamptz created_at
        timestamptz updated_at
    }
    roles {
        int id PK
        string name UK
        string description
        bool is_system
    }
    permissions {
        int id PK
        string code UK
        string description
    }
    refresh_tokens {
        uuid id PK
        uuid user_id FK
        string token_hash UK "SHA-256, never the raw token"
        uuid family_id "one family per login session"
        timestamptz created_at
        timestamptz expires_at
        timestamptz revoked_at
        uuid replaced_by_id
    }
```

The initial Alembic migration also seeds the permission catalogue and the three system
roles (`admin`, `manager`, `user`). Migrations run automatically when the Docker
container starts.

## Refresh-token rotation

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as AuthForge
    participant D as PostgreSQL
    C->>A: POST /auth/login (email, password)
    A->>D: store hash(R1), family F
    A-->>C: access token + R1
    C->>A: POST /auth/refresh (R1)
    A->>D: SELECT … FOR UPDATE where hash = hash(R1)
    A->>D: revoke R1, store hash(R2) in family F
    A-->>C: access token + R2
    Note over C,A: An attacker replays the stolen R1
    C->>A: POST /auth/refresh (R1)
    A->>D: R1 already revoked → revoke whole family F
    A-->>C: 401 — R2 is now unusable too
```

`SELECT … FOR UPDATE` serialises concurrent refreshes of the same token, so it cannot be
rotated twice.

## Known limitations

- The login rate limiter lives in process memory. With several replicas, each one keeps
  its own counters; a shared store (e.g. Redis) would be needed for a global limit.
- Access tokens are stateless: a token stays valid until it expires (15 minutes by
  default) even after logout. Refresh tokens are revoked immediately, and every request
  re-loads the user, so deactivated users and removed permissions take effect at once.
