"""/api/v1/auth — registration, login, token refresh, logout, password change."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm

from authforge.api.dependencies import AuthServiceDep, CurrentUserDep
from authforge.api.schemas import (
    ChangePasswordRequest,
    ErrorResponse,
    RefreshRequest,
    RegisterRequest,
    TokenPair,
    UserRead,
)
from authforge.services.auth import IssuedTokens

router = APIRouter(prefix="/auth", tags=["Authentication"])

_401: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication failed"}
}


def _token_response(tokens: IssuedTokens, response: Response) -> TokenPair:
    # Tokens must never be cached by browsers or proxies.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return TokenPair(
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        expires_in=tokens.expires_in,
    )


@router.post(
    "/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"model": ErrorResponse, "description": "Email already registered"}},
    summary="Create an account (gets the default 'user' role)",
)
async def register(body: RegisterRequest, service: AuthServiceDep) -> UserRead:
    user = await service.register(body.email, body.password, body.full_name)
    return UserRead.model_validate(user)


@router.post(
    "/login",
    response_model=TokenPair,
    responses={**_401, 429: {"model": ErrorResponse, "description": "Too many attempts"}},
    summary="OAuth2 password flow: exchange email/password for a token pair",
)
async def login(
    request: Request,
    response: Response,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    service: AuthServiceDep,
) -> TokenPair:
    client_ip = request.client.host if request.client else "unknown"
    tokens = await service.login(form.username, form.password, client_ip)
    return _token_response(tokens, response)


@router.post(
    "/refresh",
    response_model=TokenPair,
    responses=_401,
    summary="Rotate a refresh token (single use; reuse revokes the session)",
)
async def refresh(body: RefreshRequest, response: Response, service: AuthServiceDep) -> TokenPair:
    tokens = await service.refresh(body.refresh_token)
    return _token_response(tokens, response)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the session that owns this refresh token (idempotent)",
)
async def logout(body: RefreshRequest, service: AuthServiceDep) -> None:
    await service.logout(body.refresh_token)


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=_401,
    summary="Change your password and revoke every active session",
)
async def change_password(
    body: ChangePasswordRequest, user: CurrentUserDep, service: AuthServiceDep
) -> None:
    await service.change_password(user, body.current_password, body.new_password)
