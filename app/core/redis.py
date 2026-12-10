import time
from typing import Protocol

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.errors import ServiceUnavailableError


class RedisLike(Protocol):
    async def get(self, name: str) -> bytes | str | None: ...
    async def set(
        self, name: str, value: str | int, ex: int | None = None, nx: bool = False
    ) -> object: ...
    async def incr(self, name: str) -> int: ...
    async def expire(self, name: str, time: int) -> object: ...
    async def exists(self, *names: str) -> int: ...
    async def ping(self) -> object: ...


def create_redis(url: str) -> Redis:
    return Redis.from_url(url)


class TokenDenylist:
    def __init__(self, redis: RedisLike) -> None:
        self.redis = redis

    @staticmethod
    def _key(jti: str) -> str:
        return f"revoked:jti:{jti}"

    async def revoke(self, jti: str, exp: int) -> None:
        ttl = int(exp - time.time())
        if ttl > 0:
            await self.redis.set(self._key(jti), 1, ex=ttl)

    async def is_revoked(self, jti: str) -> bool:
        try:
            return bool(await self.redis.exists(self._key(jti)))
        except (RedisError, ConnectionError) as exc:
            raise ServiceUnavailableError() from exc
