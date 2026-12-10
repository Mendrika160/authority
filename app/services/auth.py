from datetime import datetime, timezone
from uuid import UUID

from app.core.errors import ConflictError, UnauthorizedError
from app.core.redis import TokenDenylist
from app.core.security import (
    DUMMY_HASH,
    hash_password,
    needs_rehash,
    normalize_email,
    verify_password,
)
from app.core.tokens import TokenService
from app.models import User
from app.repositories.refresh_token import RefreshTokenRepository
from app.repositories.user import UserRepository
from app.schemas.auth import IntrospectResponse, LoginRequest, RegisterRequest, TokenPair


def effective_access(user: User) -> tuple[list[str], list[str]]:
    roles = sorted({role.name for role in user.roles})
    perms = sorted({perm.name for role in user.roles for perm in role.permissions})
    return roles, perms


class AuthService:
    def __init__(
        self,
        users: UserRepository,
        refresh_tokens: RefreshTokenRepository,
        tokens: TokenService,
        denylist: TokenDenylist,
    ) -> None:
        self.users = users
        self.refresh_tokens = refresh_tokens
        self.tokens = tokens
        self.denylist = denylist

    async def register(self, data: RegisterRequest) -> User:
        email = normalize_email(data.email)
        if await self.users.get_by_email(email):
            raise ConflictError("user already exists")
        return await self.users.create(email=email, password_hash=hash_password(data.password))

    async def login(self, data: LoginRequest) -> TokenPair:
        user = await self.users.get_by_email(data.email)
        hashed = user.password_hash if user else DUMMY_HASH
        valid = verify_password(hashed, data.password)
        if user is None or not valid or not user.is_active:
            raise UnauthorizedError("Invalid credentials")
        if needs_rehash(user.password_hash):
            await self.users.update(user, password_hash=hash_password(data.password))
        return await self.issue_pair(user)

    async def refresh(self, refresh_token: str) -> TokenPair:
        claims = self.tokens.decode(refresh_token, "refresh")
        record = await self.refresh_tokens.get_by(jti=claims.jti)
        if record is None or record.revoked_at is not None:
            raise UnauthorizedError("Invalid token")
        if not await self.refresh_tokens.mark_used(claims.jti):
            await self.refresh_tokens.revoke_family(UUID(claims.family))
            await self.refresh_tokens.session.commit()
            raise UnauthorizedError("Refresh token reuse detected")
        user = await self.users.get(UUID(claims.sub))
        if user is None or not user.is_active:
            raise UnauthorizedError("Invalid token")
        return await self.issue_pair(user, UUID(claims.family))

    async def logout(self, access_token: str, refresh_token: str | None = None) -> None:
        access = self.tokens.decode(access_token, "access")
        refresh = self.tokens.decode(refresh_token, "refresh") if refresh_token else None
        if refresh and refresh.sub != access.sub:
            raise UnauthorizedError("Token subject mismatch")
        await self.denylist.revoke(access.jti, access.exp)
        if refresh:
            await self.refresh_tokens.revoke_family(UUID(refresh.family))

    async def introspect(self, token: str) -> IntrospectResponse:
        try:
            claims = self.tokens.decode(token, "access")
            if await self.denylist.is_revoked(claims.jti):
                return IntrospectResponse(active=False)
        except UnauthorizedError:
            return IntrospectResponse(active=False)
        return IntrospectResponse(
            active=True,
            sub=UUID(claims.sub),
            roles=claims.roles,
            perms=claims.perms,
            exp=claims.exp,
            jti=claims.jti,
        )

    async def issue_pair(self, user: User, family: UUID | None = None) -> TokenPair:
        roles, perms = effective_access(user)
        access, _ = self.tokens.issue_access(user.id, roles, perms)
        refresh, claims = self.tokens.issue_refresh(user.id, family)
        await self.refresh_tokens.create(
            jti=claims.jti,
            user_id=user.id,
            family_id=UUID(claims.family),
            expires_at=datetime.fromtimestamp(claims.exp, tz=timezone.utc),
        )
        return TokenPair(
            access_token=access,
            refresh_token=refresh,
            expires_in=self.tokens.settings.access_ttl_seconds,
        )
