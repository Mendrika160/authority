from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ForbiddenError, RateLimitedError, UnauthorizedError
from app.core.permissions import covers
from app.core.redis import RedisLike, TokenDenylist
from app.core.security import normalize_email
from app.core.tokens import TokenService
from app.db.session import get_session
from app.repositories.rbac import PermissionRepository, RoleRepository
from app.repositories.refresh_token import RefreshTokenRepository
from app.repositories.user import UserRepository
from app.services.auth import AuthService
from app.services.rbac import PermissionService, RoleService
from app.services.user import UserService

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    user_id: UUID
    roles: tuple[str, ...]
    perms: tuple[str, ...]
    jti: str
    exp: int


def get_redis(request: Request) -> RedisLike:
    return request.app.state.redis


def get_token_service(request: Request) -> TokenService:
    return request.app.state.token_service


def get_denylist(redis: RedisLike = Depends(get_redis)) -> TokenDenylist:
    return TokenDenylist(redis)


def get_auth_service(
    session: AsyncSession = Depends(get_session),
    tokens: TokenService = Depends(get_token_service),
    denylist: TokenDenylist = Depends(get_denylist),
) -> AuthService:
    return AuthService(UserRepository(session), RefreshTokenRepository(session), tokens, denylist)


def get_user_service(session: AsyncSession = Depends(get_session)) -> UserService:
    return UserService(UserRepository(session))


def get_role_service(session: AsyncSession = Depends(get_session)) -> RoleService:
    return RoleService(RoleRepository(session))


def get_permission_service(session: AsyncSession = Depends(get_session)) -> PermissionService:
    return PermissionService(PermissionRepository(session))


async def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    tokens: TokenService = Depends(get_token_service),
    denylist: TokenDenylist = Depends(get_denylist),
) -> Principal:
    if credentials is None:
        raise UnauthorizedError("Not authenticated")
    claims = tokens.decode(credentials.credentials, "access")
    if await denylist.is_revoked(claims.jti):
        raise UnauthorizedError("Token revoked")
    return Principal(
        UUID(claims.sub), tuple(claims.roles), tuple(claims.perms), claims.jti, claims.exp
    )


def require_permission(*required: str):
    async def dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not any(covers(principal.perms, r) for r in required):
            raise ForbiddenError("Insufficient permissions")
        return principal

    return dependency


async def hit_rate_limit(redis: RedisLike, key: str, limit: int, window: int) -> None:
    await redis.set(key, 0, nx=True, ex=window)
    if await redis.incr(key) > limit:
        raise RateLimitedError("Too many requests")


async def request_email(request: Request) -> str:
    try:
        return normalize_email(str((await request.json()).get("email", "")))
    except (ValueError, AttributeError):
        return ""


def rate_limit(times: int | None = None, seconds: int | None = None, by_email: bool = False):
    async def dependency(request: Request, redis: RedisLike = Depends(get_redis)) -> None:
        settings = request.app.state.settings
        if not settings.rate_limit_enabled:
            return
        limit = times or settings.rate_limit_times
        window = seconds or settings.rate_limit_seconds
        client = request.client.host if request.client else "unknown"
        subject = await request_email(request) if by_email else client
        await hit_rate_limit(redis, f"ratelimit:{request.url.path}:{subject}", limit, window)

    return dependency
