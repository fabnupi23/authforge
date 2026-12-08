# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-07

### Added
- Registration, OAuth2 password login, refresh-token rotation, logout and password change.
- Argon2id password hashing with transparent re-hashing and timing equalisation for unknown users.
- Short-lived JWT access tokens (issuer, audience, `jti`, pinned algorithm).
- Opaque refresh tokens stored as SHA-256 hashes, rotated per use, with family-wide
  revocation when a revoked token is replayed.
- Role-based access control with permissions resolved from the database on every request.
- User administration (list/filter/paginate, activate/deactivate, assign roles) and
  role/permission management with protected system roles.
- Sliding-window rate limiting of login attempts.
- Structured JSON logging with request IDs, security headers and uniform error bodies.
- Alembic migrations with seeded permissions and system roles.
- `authforge create-admin` CLI for bootstrapping the first administrator.
- Docker image (multi-stage, non-root), docker compose stack and GitHub Actions CI.
