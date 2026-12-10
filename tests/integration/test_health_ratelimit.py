import fakeredis
import pytest

from app.core.config import Settings
from tests.auth_helpers import CREDENTIALS


class BrokenRedis(fakeredis.FakeAsyncRedis):
    async def ping(self, **kwargs):
        raise ConnectionError("down")


@pytest.fixture
def limited_settings(settings: Settings) -> Settings:
    return settings.model_copy(update={"rate_limit_enabled": True, "rate_limit_times": 3})


async def test_health_ok(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["redis"] == "up"


async def test_health_redis_down(client_for, settings):
    client = await client_for(settings, BrokenRedis())
    response = await client.get("/health")
    assert response.status_code == 503
    assert response.json()["redis"] == "down"


async def test_login_rate_limited(client_for, limited_settings):
    client = await client_for(limited_settings)
    codes = [(await client.post("/auth/login", json=CREDENTIALS)).status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]


async def test_register_rate_limited(client_for, limited_settings):
    client = await client_for(limited_settings)
    codes = [
        (
            await client.post(
                "/auth/register", json={"email": f"u{i}@example.com", "password": "password123"}
            )
        ).status_code
        for i in range(4)
    ]
    assert codes == [201, 201, 201, 429]


async def test_rate_limit_disabled_in_tests(client):
    codes = {(await client.post("/auth/login", json=CREDENTIALS)).status_code for _ in range(15)}
    assert codes == {401}
