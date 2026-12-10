from uuid import UUID

from pydantic import BaseModel, EmailStr

from app.schemas.common import LoginPassword, Password


class RegisterRequest(BaseModel):
    email: EmailStr
    password: Password


class LoginRequest(BaseModel):
    email: EmailStr
    password: LoginPassword


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class IntrospectRequest(BaseModel):
    token: str


class IntrospectResponse(BaseModel):
    active: bool
    sub: UUID | None = None
    roles: list[str] = []
    perms: list[str] = []
    exp: int | None = None
    jti: str | None = None
