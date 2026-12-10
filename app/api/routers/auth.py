from fastapi import APIRouter, Depends, status
from fastapi.security import HTTPAuthorizationCredentials

from app.api.deps import (
    Principal,
    bearer_scheme,
    get_auth_service,
    get_current_principal,
    get_user_service,
    rate_limit,
)
from app.core.errors import UnauthorizedError
from app.schemas.auth import LoginRequest, LogoutRequest, RefreshRequest, RegisterRequest, TokenPair
from app.schemas.common import Message
from app.schemas.user import UserRead
from app.services.auth import AuthService
from app.services.user import UserService

router = APIRouter(tags=["auth"])
limited = [Depends(rate_limit())]
login_limited = [Depends(rate_limit()), Depends(rate_limit(by_email=True))]


@router.post(
    "/auth/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=limited,
)
async def register(data: RegisterRequest, service: AuthService = Depends(get_auth_service)):
    return await service.register(data)


@router.post("/auth/login", response_model=TokenPair, dependencies=login_limited)
async def login(data: LoginRequest, service: AuthService = Depends(get_auth_service)):
    return await service.login(data)


@router.post("/auth/refresh", response_model=TokenPair, dependencies=limited)
async def refresh(data: RefreshRequest, service: AuthService = Depends(get_auth_service)):
    return await service.refresh(data.refresh_token)


@router.post("/auth/logout", response_model=Message, dependencies=limited)
async def logout(
    data: LogoutRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    service: AuthService = Depends(get_auth_service),
):
    if credentials is None:
        raise UnauthorizedError("Not authenticated")
    await service.logout(credentials.credentials, data.refresh_token)
    return Message(detail="logged out")


@router.get("/users/me", response_model=UserRead)
async def me(
    principal: Principal = Depends(get_current_principal),
    service: UserService = Depends(get_user_service),
):
    return await service.get(principal.user_id)
