import pytest
from sqlalchemy import func, select

from app.core.config import Settings
from app.core.security import verify_password
from app.models import Permission, Role, User
from scripts.seed import seed


def admin_settings(settings: Settings) -> Settings:
    return settings.model_copy(
        update={"admin_email": "root@example.com", "admin_password": "s3cret-passw0rd"}
    )


async def count(session, model) -> int:
    return await session.scalar(select(func.count()).select_from(model))


async def test_seed_creates_admin(session, settings):
    user = await seed(session, admin_settings(settings))
    await session.commit()
    assert user.email == "root@example.com"
    assert verify_password(user.password_hash, "s3cret-passw0rd")
    assert [role.name for role in user.roles] == ["admin"]
    assert [perm.name for perm in user.roles[0].permissions] == ["*"]


async def test_seed_is_idempotent(session, settings):
    full = admin_settings(settings)
    first = await seed(session, full)
    await session.commit()
    second = await seed(session, full)
    await session.commit()
    assert first.id == second.id
    assert [await count(session, m) for m in (User, Role, Permission)] == [1, 1, 1]
    assert len(second.roles) == 1 and len(second.roles[0].permissions) == 1


async def test_seed_without_admin_credentials_only_creates_role(session, settings):
    assert await seed(session, settings) is None
    await session.commit()
    assert [await count(session, m) for m in (User, Role, Permission)] == [0, 1, 1]


async def test_seed_rejects_short_admin_password(session, settings):
    weak = settings.model_copy(
        update={"admin_email": "root@example.com", "admin_password": "short-pass"}
    )
    with pytest.raises(ValueError, match="at least 12"):
        await seed(session, weak)
    assert await count(session, User) == 0
