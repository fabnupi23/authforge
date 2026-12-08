"""Domain errors. The API layer maps each one to an HTTP status code."""

from __future__ import annotations


class AuthForgeError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class AuthenticationError(AuthForgeError):
    status_code = 401
    code = "authentication_failed"


class PermissionDeniedError(AuthForgeError):
    status_code = 403
    code = "permission_denied"


class NotFoundError(AuthForgeError):
    status_code = 404
    code = "not_found"


class ConflictError(AuthForgeError):
    status_code = 409
    code = "conflict"


class ValidationFailedError(AuthForgeError):
    status_code = 422
    code = "validation_failed"


class RateLimitedError(AuthForgeError):
    status_code = 429
    code = "rate_limited"

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after
