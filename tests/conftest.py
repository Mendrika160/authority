from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack

import fakeredis
import httpx
import pytest
from argon2 import PasswordHasher
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import security
from app.core.config import Settings
from app.core.keys import KeyStore
from app.core.tokens import TokenService
from app.db.base import Base
from app.main import create_app

AppBuilder = Callable[..., Awaitable[FastAPI]]
ClientAttacher = Callable[[FastAPI], Awaitable[httpx.AsyncClient]]
ClientBuilder = Callable[..., Awaitable[httpx.AsyncClient]]


@pytest.fixture(scope="session", autouse=True)
def cheap_password_hasher() -> AsyncIterator[None]:
    patcher = pytest.MonkeyPatch()
    patcher.setattr(security, "_hasher", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    yield
    patcher.undo()


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://localhost:6379/0",
        rate_limit_enabled=False,
        environment="test",
    )


@pytest.fixture
def keys() -> KeyStore:
    return KeyStore.generate()


@pytest.fixture
def token_service(keys: KeyStore, settings: Settings) -> TokenService:
    return TokenService(keys, settings)


@pytest.fixture
async def redis() -> AsyncIterator[fakeredis.FakeAsyncRedis]:
    client = fakeredis.FakeAsyncRedis()
    yield client
    await client.aclose()


@pytest.fixture
async def exit_stack() -> AsyncIterator[AsyncExitStack]:
    async with AsyncExitStack() as stack:
        yield stack


@pytest.fixture
def build_app(
    exit_stack: AsyncExitStack, settings: Settings, redis: fakeredis.FakeAsyncRedis
) -> AppBuilder:
    async def build(
        app_settings: Settings | None = None, app_redis: fakeredis.FakeAsyncRedis | None = None
    ) -> FastAPI:
        application = create_app(app_settings or settings, app_redis or redis)
        await exit_stack.enter_async_context(application.router.lifespan_context(application))
        async with application.state.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        return application

    return build


@pytest.fixture
def build_client(exit_stack: AsyncExitStack) -> ClientAttacher:
    async def build(application: FastAPI) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=application)
        return await exit_stack.enter_async_context(
            httpx.AsyncClient(transport=transport, base_url="http://test")
        )

    return build


@pytest.fixture
def client_for(build_app: AppBuilder, build_client: ClientAttacher) -> ClientBuilder:
    async def build(
        app_settings: Settings | None = None, app_redis: fakeredis.FakeAsyncRedis | None = None
    ) -> httpx.AsyncClient:
        return await build_client(await build_app(app_settings, app_redis))

    return build


@pytest.fixture
async def app(build_app: AppBuilder) -> FastAPI:
    return await build_app()


@pytest.fixture
async def client(app: FastAPI, build_client: ClientAttacher) -> httpx.AsyncClient:
    return await build_client(app)


@pytest.fixture
async def session(app: FastAPI) -> AsyncIterator[AsyncSession]:
    async with app.state.sessionmaker() as db_session:
        yield db_session
