from typing import Any

import pytest
from pydantic import ValidationError

from authforge.core.config import Settings
from authforge.core.errors import RateLimitedError
from authforge.core.rate_limit import SlidingWindowRateLimiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_limiter_blocks_after_budget_and_recovers():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(3, 60, clock=clock)
    for _ in range(3):
        limiter.check("k")
        limiter.hit("k")
    with pytest.raises(RateLimitedError) as exc:
        limiter.check("k")
    assert exc.value.retry_after == 60
    clock.now += 30
    with pytest.raises(RateLimitedError) as exc:
        limiter.check("k")
    assert exc.value.retry_after == 30
    clock.now += 30
    limiter.check("k")  # window elapsed


def test_limiter_keys_are_independent_and_resettable():
    limiter = SlidingWindowRateLimiter(1, 60, clock=FakeClock())
    limiter.hit("a")
    limiter.check("b")
    with pytest.raises(RateLimitedError):
        limiter.check("a")
    limiter.reset("a")
    limiter.check("a")


BASE: dict[str, Any] = {"database_url": "postgresql+asyncpg://u:p@h/db", "_env_file": None}


def test_settings_require_a_strong_jwt_secret():
    with pytest.raises(ValidationError, match="at least 32"):
        Settings(jwt_secret="short", **BASE)


def test_settings_require_the_async_driver():
    with pytest.raises(ValidationError, match="asyncpg"):
        Settings(database_url="postgresql://u:p@h/db", jwt_secret="x" * 40, _env_file=None)


def test_settings_from_environment(monkeypatch):
    monkeypatch.setenv("AUTHFORGE_DATABASE_URL", "postgresql+asyncpg://u:p@h/db")
    monkeypatch.setenv("AUTHFORGE_JWT_SECRET", "y" * 40)
    monkeypatch.setenv("AUTHFORGE_ACCESS_TOKEN_TTL_MINUTES", "5")
    settings = Settings(_env_file=None)
    assert settings.access_token_ttl_minutes == 5
    assert "y" * 40 not in repr(settings)


def test_token_ttl_bounds(monkeypatch):
    with pytest.raises(ValidationError):
        Settings(jwt_secret="x" * 40, access_token_ttl_minutes=0, **BASE)
    with pytest.raises(ValidationError):
        Settings(jwt_secret="x" * 40, refresh_token_ttl_days=365, **BASE)
