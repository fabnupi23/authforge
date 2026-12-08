"""Command-line tools.

    authforge create-admin --email admin@example.com

The password is read interactively (never from a command-line argument, which
would leak into shell history) or from ``AUTHFORGE_ADMIN_PASSWORD`` for
non-interactive environments such as containers.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys

from pydantic import TypeAdapter, ValidationError

from authforge.api.schemas import Password
from authforge.core.config import Settings, get_settings
from authforge.core.security import hash_password
from authforge.db.session import build_engine, build_session_factory
from authforge.domain.models import User
from authforge.repositories import RoleRepository, UserRepository

_password_adapter: TypeAdapter[str] = TypeAdapter(Password)


def _read_password() -> str:
    from_env = os.environ.get("AUTHFORGE_ADMIN_PASSWORD")
    if from_env:
        return from_env
    first = getpass.getpass("Admin password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match")
    return first


async def create_admin(email: str, password: str, settings: Settings | None = None) -> str:
    """Create an admin user, or grant the admin role to an existing one."""
    engine = build_engine(settings or get_settings())
    try:
        async with build_session_factory(engine)() as session:
            admin_role = await RoleRepository(session).get_by_name("admin")
            if admin_role is None:
                raise SystemExit("Role 'admin' not found: run `alembic upgrade head` first")
            users = UserRepository(session)
            user = await users.get_by_email(email)
            if user is None:
                user = User(
                    email=email.lower(), hashed_password=hash_password(password), roles=[admin_role]
                )
                users.add(user)
                outcome = "created"
            else:
                if admin_role not in user.roles:
                    user.roles = [*user.roles, admin_role]
                outcome = "promoted"
            await session.commit()
            return outcome
    finally:
        await engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="authforge")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin", help="Create (or promote) an administrator")
    admin.add_argument("--email", required=True)
    args = parser.parse_args(argv)

    if args.command == "create-admin":
        password = _read_password()
        try:
            _password_adapter.validate_python(password)
        except ValidationError as exc:
            print(f"Invalid password: {exc.errors()[0]['msg']}", file=sys.stderr)
            return 2
        outcome = asyncio.run(create_admin(args.email, password))
        print(f"Admin {outcome}: {args.email.lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
