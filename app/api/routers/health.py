from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_redis
from app.core.redis import RedisLike
from app.db.session import get_session

router = APIRouter(tags=["health"])


async def is_up(check) -> bool:
    try:
        await check()
    except Exception:
        return False
    return True


@router.get("/health")
async def health(
    response: Response,
    session: AsyncSession = Depends(get_session),
    redis: RedisLike = Depends(get_redis),
):
    database = await is_up(lambda: session.execute(text("SELECT 1")))
    cache = await is_up(redis.ping)
    healthy = database and cache
    if not healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {
        "status": "ok" if healthy else "unavailable",
        "database": "up" if database else "down",
        "redis": "up" if cache else "down",
    }
