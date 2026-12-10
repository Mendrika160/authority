import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from app.repositories.rbac import PermissionRepository


@pytest.fixture
def repo(session) -> PermissionRepository:
    return PermissionRepository(session)


async def test_create_and_get(repo):
    created = await repo.create(name="doc:read", description="read docs")
    assert created.id is not None
    assert (await repo.get(created.id)).name == "doc:read"
    assert (await repo.get_by(name="doc:read")).id == created.id


async def test_get_missing_returns_none(repo):
    assert await repo.get(uuid.uuid4()) is None
    assert await repo.get_by(name="nope:nope") is None


async def test_update(repo):
    obj = await repo.create(name="doc:read")
    updated = await repo.update(obj, description="changed")
    assert updated.description == "changed"
    assert (await repo.get(obj.id)).description == "changed"


async def test_delete(repo):
    obj = await repo.create(name="doc:read")
    await repo.delete(obj)
    assert await repo.get(obj.id) is None


async def test_list_pagination_and_total(repo):
    for index in range(5):
        await repo.create(name=f"doc:item_{chr(97 + index)}")
    first, total = await repo.list(offset=0, limit=2)
    second, _ = await repo.list(offset=2, limit=2)
    last, _ = await repo.list(offset=4, limit=2)
    assert total == 5
    assert [len(first), len(second), len(last)] == [2, 2, 1]
    names = [p.name for p in first + second + last]
    assert len(set(names)) == 5


async def test_get_many(repo):
    a = await repo.create(name="doc:a")
    b = await repo.create(name="doc:b")
    await repo.create(name="doc:c")
    found = await repo.get_many([a.id, b.id, uuid.uuid4()])
    assert {p.name for p in found} == {"doc:a", "doc:b"}
    assert await repo.get_many([]) == []


async def test_unique_violation_raises(repo):
    await repo.create(name="doc:read")
    with pytest.raises(IntegrityError):
        await repo.create(name="doc:read")
