import asyncio

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.security import hash_password
from app.db.session import make_engine, make_sessionmaker
from app.models import Permission, Role, User

ADMIN_ROLE = "admin"
WILDCARD = "*"
MIN_ADMIN_PASSWORD_LENGTH = 12


async def get_or_create(session: AsyncSession, model: type, defaults: dict | None = None, **keys):
    instance = await session.scalar(select(model).filter_by(**keys))
    if instance is None:
        instance = model(**keys, **(defaults or {}))
        session.add(instance)
        await session.flush()
    return instance


async def seed(session: AsyncSession, settings: Settings) -> User | None:
    permission = await get_or_create(session, Permission, name=WILDCARD)
    role = await get_or_create(session, Role, {"permissions": []}, name=ADMIN_ROLE)
    if permission not in role.permissions:
        role.permissions.append(permission)
    if not (settings.admin_email and settings.admin_password):
        await session.flush()
        return None
    if len(settings.admin_password) < MIN_ADMIN_PASSWORD_LENGTH:
        raise ValueError(f"admin password must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters")
    user = await get_or_create(
        session,
        User,
        {"password_hash": hash_password(settings.admin_password), "roles": []},
        email=settings.admin_email,
    )
    if role not in user.roles:
        user.roles.append(role)
    await session.flush()
    return user


async def main() -> None:
    settings = get_settings()
    engine = make_engine(settings.database_url)
    async with make_sessionmaker(engine)() as session:
        await seed(session, settings)
        await session.commit()
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
