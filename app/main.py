from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.routers import api_router
from app.core.config import Settings, get_settings
from app.core.errors import register_handlers
from app.core.keys import KeyStore
from app.core.redis import RedisLike, create_redis
from app.core.tokens import TokenService
from app.db.session import make_engine, make_sessionmaker


def create_app(settings: Settings | None = None, redis: RedisLike | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_engine(settings.database_url)
        client = redis or create_redis(settings.redis_url)
        keys = KeyStore.from_settings(settings)
        app.state.settings = settings
        app.state.engine = engine
        app.state.sessionmaker = make_sessionmaker(engine)
        app.state.redis = client
        app.state.keys = keys
        app.state.token_service = TokenService(keys, settings)
        try:
            yield
        finally:
            if redis is None:
                await client.aclose()
            await engine.dispose()

    app = FastAPI(title="Authority", lifespan=lifespan)
    register_handlers(app)
    app.include_router(api_router)
    return app
