import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest

from authforge.core import security
from authforge.core.config import Settings
from authforge.core.errors import AuthenticationError

SECRET = "unit-test-secret-which-is-definitely-long-enough"


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url="postgresql+asyncpg://u:p@localhost/x_test",
        jwt_secret=SECRET,
        _env_file=None,
    )


def test_password_hash_roundtrip():
    hashed = security.hash_password("s3cret-passphrase")
    assert hashed.startswith("$argon2id$")
    assert security.verify_password("s3cret-passphrase", hashed)
    assert not security.verify_password("wrong", hashed)
    assert not security.password_needs_rehash(hashed)


def test_hashes_are_salted():
    assert security.hash_password("same") != security.hash_password("same")


def test_verify_handles_garbage_hashes():
    assert not security.verify_password("x", "not-a-hash")


def test_burn_password_check_does_not_raise():
    security.burn_password_check("anything")


def test_access_token_roundtrip(settings):
    user_id = uuid.uuid4()
    token, expires_in = security.create_access_token(settings, user_id, ["admin"])
    claims = security.decode_access_token(settings, token)
    assert claims.subject == user_id
    assert claims.roles == ["admin"]
    assert expires_in == 900
    assert claims.expires_at > datetime.now(UTC)


def test_expired_token(settings):
    token, _ = security.create_access_token(
        settings, uuid.uuid4(), [], now=datetime.now(UTC) - timedelta(hours=2)
    )
    with pytest.raises(AuthenticationError, match="expired"):
        security.decode_access_token(settings, token)


def _forge(
    payload_overrides: dict[str, object], key: str = SECRET, algorithm: str = "HS256"
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(uuid.uuid4()),
        "jti": "x",
        "type": "access",
        "roles": [],
        "iss": "authforge",
        "aud": "authforge-api",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    payload.update(payload_overrides)
    payload = {k: v for k, v in payload.items() if v is not None}
    return jwt.encode(payload, key, algorithm=algorithm)


@pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning")
@pytest.mark.parametrize(
    "token_factory",
    [
        lambda: _forge({}, key="another-secret-which-is-also-long-enough!!"),
        lambda: _forge({"aud": "someone-else"}),
        lambda: _forge({"iss": "evil"}),
        lambda: _forge({"type": "refresh"}),
        lambda: _forge({"sub": "not-a-uuid"}),
        lambda: _forge({"jti": None}),
        lambda: _forge({}, algorithm="HS512"),  # algorithm confusion
        lambda: jwt.encode({"sub": str(uuid.uuid4())}, key=None, algorithm="none"),
        lambda: "not.a.jwt",
    ],
    ids=[
        "wrong-key",
        "audience",
        "issuer",
        "type",
        "subject",
        "missing-jti",
        "alg",
        "none",
        "garbage",
    ],
)
def test_invalid_tokens_are_rejected(settings, token_factory):
    with pytest.raises(AuthenticationError):
        security.decode_access_token(settings, token_factory())


def test_refresh_tokens_are_random_and_hashed():
    a, b = security.generate_refresh_token(), security.generate_refresh_token()
    assert a != b
    assert len(a) >= 64
    digest = security.hash_refresh_token(a)
    assert len(digest) == 64
    assert digest != a
    assert digest == security.hash_refresh_token(a)
