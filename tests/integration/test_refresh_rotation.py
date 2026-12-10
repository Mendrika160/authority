from datetime import datetime, timedelta, timezone

import jwt

from app.core.tokens import ALGORITHM
from tests.auth_helpers import bearer, register_and_login


async def refresh(client, token):
    return await client.post("/auth/refresh", json={"refresh_token": token})


async def test_refresh_rotates_tokens(client):
    tokens = await register_and_login(client)
    response = await refresh(client, tokens["refresh_token"])
    assert response.status_code == 200
    rotated = response.json()
    assert rotated["refresh_token"] != tokens["refresh_token"]
    me = await client.get("/users/me", headers=bearer(rotated["access_token"]))
    assert me.status_code == 200


async def test_refresh_chain_keeps_working(client):
    tokens = await register_and_login(client)
    original = tokens["refresh_token"]
    for _ in range(3):
        response = await refresh(client, tokens["refresh_token"])
        assert response.status_code == 200
        tokens = response.json()
    assert (await refresh(client, original)).status_code == 401


async def test_reuse_revokes_entire_family(client):
    first = await register_and_login(client)
    second = (await refresh(client, first["refresh_token"])).json()
    reused = await refresh(client, first["refresh_token"])
    assert reused.status_code == 401
    assert (await refresh(client, second["refresh_token"])).status_code == 401


async def test_reuse_does_not_affect_other_family(client):
    first = await register_and_login(client)
    other = (
        await client.post(
            "/auth/login", json={"email": "user@example.com", "password": "password123"}
        )
    ).json()
    await refresh(client, first["refresh_token"])
    assert (await refresh(client, first["refresh_token"])).status_code == 401
    assert (await refresh(client, other["refresh_token"])).status_code == 200


async def test_access_token_cannot_refresh(client):
    tokens = await register_and_login(client)
    assert (await refresh(client, tokens["access_token"])).status_code == 401


async def test_garbage_refresh_token(client):
    assert (await refresh(client, "garbage")).status_code == 401


async def test_expired_refresh_token(client, app):
    tokens = await register_and_login(client)
    claims = jwt.decode(tokens["refresh_token"], options={"verify_signature": False})
    claims["exp"] = int((datetime.now(timezone.utc) - timedelta(seconds=10)).timestamp())
    keys = app.state.keys
    expired = jwt.encode(claims, keys.private_pem, algorithm=ALGORITHM, headers={"kid": keys.kid})
    assert (await refresh(client, expired)).status_code == 401


async def test_unknown_refresh_jti_rejected(client, app):
    tokens = await register_and_login(client)
    forged, _ = app.state.token_service.issue_refresh(
        jwt.decode(tokens["refresh_token"], options={"verify_signature": False})["sub"]
    )
    assert (await refresh(client, forged)).status_code == 401


async def test_refresh_rate_limited(client_for, settings):
    client = await client_for(
        settings.model_copy(update={"rate_limit_enabled": True, "rate_limit_times": 2})
    )
    codes = [(await refresh(client, "garbage")).status_code for _ in range(3)]
    assert codes == [401, 401, 429]
