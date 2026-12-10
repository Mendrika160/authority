from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models import Permission, Role, User
from app.services.auth import effective_access


def permissions_role_name(email: str) -> str:
    return f"perms:{email}"


async def create_user(
    session: AsyncSession,
    email: str = "user@example.com",
    password: str = "password123",
    perms: list[str] | None = None,
    roles: list[str] | None = None,
) -> User:
    role_models = [Role(name=name, permissions=[]) for name in roles or []]
    if perms:
        role_models.append(
            Role(
                name=permissions_role_name(email),
                permissions=[Permission(name=name) for name in perms],
            )
        )
    user = User(email=email, password_hash=hash_password(password), roles=role_models)
    session.add(user)
    await session.commit()
    return user


def auth_headers(app: FastAPI, user: User) -> dict[str, str]:
    roles, perms = effective_access(user)
    token, _ = app.state.token_service.issue_access(user.id, roles, perms)
    return {"Authorization": f"Bearer {token}"}
