import fakeredis
import pytest

from app.repositories.user import UserRepository
from tests.auth_helpers import CREDENTIALS, bearer, login, register_and_login
from tests.factories import create_user

WRONG = {**CREDENTIALS, "email": "ghost@example.com"}


async def test_register_returns_user(client):
    response = await client.post("/auth/register", json=CREDENTIALS)
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == CREDENTIALS["email"]
    assert "password" not in body and "password_hash" not in body


async def test_register_duplicate_conflicts(client):
    await client.post("/auth/register", json=CREDENTIALS)
    response = await client.post("/auth/register", json=CREDENTIALS)
    assert response.status_code == 409
    assert response.json()["code"] == "conflict"


@pytest.mark.parametrize(
    "payload",
    [
        {"email": "not-an-email", "password": "password123"},
        {"email": "a@example.com", "password": "short"},
        {"email": "a@example.com"},
    ],
)
async def test_register_validation(client, payload):
    response = await client.post("/auth/register", json=payload)
    assert response.status_code == 422


async def test_login_returns_token_pair(client):
    tokens = await register_and_login(client)
    assert tokens["token_type"] == "bearer"
    assert tokens["expires_in"] > 0
    assert tokens["access_token"] != tokens["refresh_token"]


async def test_login_wrong_password(client):
    await client.post("/auth/register", json=CREDENTIALS)
    response = await client.post("/auth/login", json={**CREDENTIALS, "password": "wrong-password"})
    assert response.status_code == 401


async def test_login_unknown_user(client):
    response = await client.post("/auth/login", json=CREDENTIALS)
    assert response.status_code == 401


async def test_login_inactive_user(client, session):
    user = await create_user(session)
    user.is_active = False
    await session.commit()
    response = await client.post("/auth/login", json=CREDENTIALS)
    assert response.status_code == 401


async def test_me_requires_token(client):
    assert (await client.get("/users/me")).status_code == 401
    assert (await client.get("/users/me", headers=bearer("garbage"))).status_code == 401


async def test_me_returns_current_user(client):
    tokens = await register_and_login(client)
    response = await client.get("/users/me", headers=bearer(tokens["access_token"]))
    assert response.status_code == 200
    assert response.json()["email"] == CREDENTIALS["email"]


async def test_me_rejects_refresh_token(client):
    tokens = await register_and_login(client)
    response = await client.get("/users/me", headers=bearer(tokens["refresh_token"]))
    assert response.status_code == 401


async def test_logout_revokes_access_token(client):
    tokens = await register_and_login(client)
    headers = bearer(tokens["access_token"])
    response = await client.post(
        "/auth/logout", json={"refresh_token": tokens["refresh_token"]}, headers=headers
    )
    assert response.status_code == 200
    assert (await client.get("/users/me", headers=headers)).status_code == 401
    refreshed = await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 401


async def test_logout_without_refresh_token(client):
    tokens = await register_and_login(client)
    headers = bearer(tokens["access_token"])
    assert (await client.post("/auth/logout", json={}, headers=headers)).status_code == 200
    assert (await client.get("/users/me", headers=headers)).status_code == 401


async def test_logout_requires_authentication(client):
    assert (await client.post("/auth/logout", json={})).status_code == 401


async def test_logout_subject_mismatch_rejected(client):
    mine = await register_and_login(client)
    other_credentials = {"email": "other@example.com", "password": "password123"}
    await client.post("/auth/register", json=other_credentials)
    other = await login(client, other_credentials)
    response = await client.post(
        "/auth/logout",
        json={"refresh_token": other["refresh_token"]},
        headers=bearer(mine["access_token"]),
    )
    assert response.status_code == 401
    assert (await client.get("/users/me", headers=bearer(mine["access_token"]))).status_code == 200
    refreshed = await client.post("/auth/refresh", json={"refresh_token": other["refresh_token"]})
    assert refreshed.status_code == 200


async def test_refresh_after_logout_rejected(client):
    tokens = await register_and_login(client)
    await client.post(
        "/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers=bearer(tokens["access_token"]),
    )
    refreshed = await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 401


async def test_login_deactivated_after_register(client, session):
    await client.post("/auth/register", json=CREDENTIALS)
    user = await UserRepository(session).get_by_email(CREDENTIALS["email"])
    user.is_active = False
    await session.commit()
    response = await client.post("/auth/login", json=CREDENTIALS)
    assert response.status_code == 401
    assert response.json() == (await client.post("/auth/login", json=WRONG)).json()


async def test_email_case_insensitive(client):
    await client.post("/auth/register", json={**CREDENTIALS, "email": " User@Example.COM "})
    duplicate = await client.post("/auth/register", json=CREDENTIALS)
    assert duplicate.status_code == 409
    mixed = await client.post("/auth/login", json={**CREDENTIALS, "email": "USER@example.com"})
    assert mixed.status_code == 200


async def test_denylist_outage_returns_503(client_for, settings):
    class DownRedis(fakeredis.FakeAsyncRedis):
        async def exists(self, *names):
            raise ConnectionError("down")

    client = await client_for(settings, DownRedis())
    tokens = await register_and_login(client)
    response = await client.get("/users/me", headers=bearer(tokens["access_token"]))
    assert response.status_code == 503
