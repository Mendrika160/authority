import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import UUID

import jwt

from app.core.config import Settings
from app.core.errors import UnauthorizedError
from app.core.keys import KeyStore

ALGORITHM = "RS256"


@dataclass(frozen=True)
class TokenClaims:
    sub: str
    jti: str
    typ: str
    exp: int
    roles: list[str] = field(default_factory=list)
    perms: list[str] = field(default_factory=list)
    family: str | None = None


class TokenService:
    def __init__(self, keys: KeyStore, settings: Settings) -> None:
        self.keys = keys
        self.settings = settings

    def _issue(
        self, typ: str, ttl: int, user_id: UUID | str, **extra: object
    ) -> tuple[str, TokenClaims]:
        now = datetime.now(timezone.utc)
        exp = int((now + timedelta(seconds=ttl)).timestamp())
        jti = uuid.uuid4().hex
        payload = {
            "sub": str(user_id),
            "iss": self.settings.jwt_issuer,
            "aud": self.settings.jwt_audience,
            "iat": int(now.timestamp()),
            "exp": exp,
            "jti": jti,
            "typ": typ,
            **extra,
        }
        token = jwt.encode(
            payload, self.keys.private_pem, algorithm=ALGORITHM, headers={"kid": self.keys.kid}
        )
        return token, self._claims(payload)

    @staticmethod
    def _claims(payload: dict) -> TokenClaims:
        return TokenClaims(
            sub=payload["sub"],
            jti=payload["jti"],
            typ=payload["typ"],
            exp=payload["exp"],
            roles=list(payload.get("roles", [])),
            perms=list(payload.get("perms", [])),
            family=payload.get("family"),
        )

    def issue_access(
        self, user_id: UUID | str, roles: list[str], perms: list[str]
    ) -> tuple[str, TokenClaims]:
        return self._issue(
            "access", self.settings.access_ttl_seconds, user_id, roles=roles, perms=perms
        )

    def issue_refresh(
        self, user_id: UUID | str, family: UUID | None = None
    ) -> tuple[str, TokenClaims]:
        return self._issue(
            "refresh",
            self.settings.refresh_ttl_seconds,
            user_id,
            family=str(family or uuid.uuid4()),
        )

    def decode(self, token: str, expected_typ: str) -> TokenClaims:
        try:
            payload = jwt.decode(
                token,
                self.keys.public_key,
                algorithms=[ALGORITHM],
                audience=self.settings.jwt_audience,
                issuer=self.settings.jwt_issuer,
                options={"require": ["exp", "iat", "sub", "jti", "typ"]},
            )
        except jwt.PyJWTError as exc:
            raise UnauthorizedError("Invalid token") from exc
        if payload["typ"] != expected_typ:
            raise UnauthorizedError("Wrong token type")
        if expected_typ == "refresh" and not payload.get("family"):
            raise UnauthorizedError("Invalid token")
        return self._claims(payload)
