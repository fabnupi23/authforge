# Contributing

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install
cp .env.example .env                 # then fill in real local values
```

You need a PostgreSQL server with two databases: one for development and one whose
name ends in `_test` (the test suite drops and recreates its schema on every run and
refuses to touch any other database).

## Quality gates

Every pull request must pass the same checks CI runs:

```bash
ruff check .
ruff format --check .
mypy src tests
pytest --cov            # fails below 90 % coverage
pip-audit --skip-editable
```

## Conventions

- **Commits** follow [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `build:`, `ci:`, `chore:`).
- **Layers**: routers (`api/`) only translate HTTP ↔ service calls; business rules live in
  `services/`; SQL lives in `repositories/`. Services never import from `api/`.
- **Schema changes** need an Alembic migration:
  `alembic revision --autogenerate -m "describe change"`, then review the generated file.
- **Security-relevant changes** (tokens, hashing, permissions) must include tests for
  the failure paths, not only the happy path.
- Never commit secrets. `.env` is git-ignored; document new settings in `.env.example`.
