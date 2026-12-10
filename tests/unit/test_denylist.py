import time

import pytest
from fakeredis import FakeAsyncRedis

from app.core.redis import TokenDenylist

KEY = "revoked:jti:jti-1"


@pytest.fixture
def denylist(redis: FakeAsyncRedis) -> TokenDenylist:
    return TokenDenylist(redis)


async def test_unrevoked_is_not_revoked(denylist: TokenDenylist):
    assert not await denylist.is_revoked("jti-1")


async def test_revoke_then_revoked(denylist: TokenDenylist):
    await denylist.revoke("jti-1", int(time.time()) + 60)
    assert await denylist.is_revoked("jti-1")
    assert not await denylist.is_revoked("jti-2")


async def test_ttl_matches_remaining_life(denylist: TokenDenylist, redis: FakeAsyncRedis):
    await denylist.revoke("jti-1", int(time.time()) + 100)
    assert 95_000 <= await redis.pttl(KEY) <= 100_000


async def test_expired_token_not_stored(denylist: TokenDenylist, redis: FakeAsyncRedis):
    await denylist.revoke("jti-1", int(time.time()) - 5)
    assert await redis.exists(KEY) == 0
    assert not await denylist.is_revoked("jti-1")


async def test_entry_gone_after_expiry(denylist: TokenDenylist, redis: FakeAsyncRedis):
    await denylist.revoke("jti-1", int(time.time()) + 60)
    await redis.delete(KEY)
    assert not await denylist.is_revoked("jti-1")
