"""Application factory, middleware and error handling."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from authforge import __version__
from authforge.api.schemas import HealthResponse
from authforge.api.v1 import auth, roles, users
from authforge.core.config import Settings, get_settings
from authforge.core.errors import AuthenticationError, AuthForgeError, RateLimitedError
from authforge.core.logging import request_id_var, setup_logging
from authforge.core.rate_limit import SlidingWindowRateLimiter
from authforge.db.session import build_engine, build_session_factory

logger = logging.getLogger("authforge")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def _register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AuthForgeError)
    async def _domain_error(_: Request, exc: AuthForgeError) -> JSONResponse:
        headers: dict[str, str] = {}
        if isinstance(exc, AuthenticationError):
            headers["WWW-Authenticate"] = "Bearer"
        if isinstance(exc, RateLimitedError):
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.message, "code": exc.code},
            headers=headers,
        )

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_error", extra={"path": request.url.path})
        return JSONResponse(
            status_code=500, content={"detail": "Internal server error", "code": "internal_error"}
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    setup_logging(settings.log_level, settings.log_json)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = build_engine(settings)
        app.state.settings = settings
        app.state.engine = engine
        app.state.session_factory = build_session_factory(engine)
        app.state.login_rate_limiter = SlidingWindowRateLimiter(
            settings.login_rate_limit_attempts, settings.login_rate_limit_window_seconds
        )
        logger.info("startup", extra={"version": __version__, "env": settings.environment})
        yield
        await engine.dispose()

    app = FastAPI(
        title="AuthForge",
        version=__version__,
        description=(
            "Authentication & authorization service: Argon2id password hashing, short-lived "
            "JWT access tokens, rotating refresh tokens with reuse detection, and RBAC."
        ),
        lifespan=lifespan,
        license_info={"name": "MIT"},
        docs_url="/docs",
        redoc_url="/redoc",
    )

    @app.middleware("http")
    async def request_context(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        incoming = request.headers.get("X-Request-ID", "")
        request_id = incoming if 0 < len(incoming) <= 64 else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = request_id
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )

    _register_error_handlers(app)
    for router in (auth.router, users.router, roles.router):
        app.include_router(router, prefix="/api/v1")

    @app.get(
        "/health",
        response_model=HealthResponse,
        tags=["Health"],
        responses={503: {"model": HealthResponse, "description": "Database unavailable"}},
    )
    async def health(request: Request, response: Response) -> HealthResponse:
        try:
            async with request.app.state.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            logger.exception("health_db_check_failed")
            db_ok = False
        if not db_ok:
            # Lets orchestrators (Docker, Kubernetes) mark the instance unhealthy.
            response.status_code = 503
        return HealthResponse(
            status="ok" if db_ok else "degraded",
            database="ok" if db_ok else "unavailable",
            version=__version__,
        )

    return app
