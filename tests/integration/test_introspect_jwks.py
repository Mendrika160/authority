import jwt
from jwt import PyJWKSet

from tests.auth_helpers import bearer, register_and_login


async def introspect(client, token):
    response = await client.post("/introspect", json={"token": token})
    assert response.status_code == 200
    return response.json()


async def test_introspect_active_token(client):
    tokens = await register_and_login(client)
    body = await introspect(client, tokens["access_token"])
    assert body["active"] is True
    assert body["sub"] and body["jti"] and body["exp"]


async def test_introspect_garbage_is_inactive(client):
    assert (await introspect(client, "garbage"))["active"] is False


async def test_introspect_refresh_token_is_inactive(client):
    tokens = await register_and_login(client)
    assert (await introspect(client, tokens["refresh_token"]))["active"] is False


async def test_introspect_revoked_token_is_inactive(client):
    tokens = await register_and_login(client)
    await client.post("/auth/logout", json={}, headers=bearer(tokens["access_token"]))
    assert (await introspect(client, tokens["access_token"]))["active"] is False


async def test_jwks_verifies_issued_token(client, settings):
    tokens = await register_and_login(client)
    response = await client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    jwk_set = PyJWKSet.from_dict(response.json())
    header = jwt.get_unverified_header(tokens["access_token"])
    key = jwk_set[header["kid"]].key
    claims = jwt.decode(
        tokens["access_token"],
        key,
        algorithms=["RS256"],
        audience=settings.jwt_audience,
        issuer=settings.jwt_issuer,
    )
    assert claims["typ"] == "access"
