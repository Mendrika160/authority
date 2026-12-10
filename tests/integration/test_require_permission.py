from uuid import uuid4

import pytest

from app.api.deps import Principal, require_permission
from app.core.errors import ForbiddenError
from tests.factories import auth_headers, create_user


@pytest.mark.parametrize(
    "perms,status",
    [
        ([], 403),
        (["role:read"], 403),
        (["user:read"], 200),
        (["user:*"], 200),
        (["*"], 200),
        (["role:*"], 403),
        (["user:write", "user:read"], 200),
    ],
)
async def test_list_users_permission_matrix(client, app, session, perms, status):
    user = await create_user(session, perms=perms)
    response = await client.get("/users", headers=auth_headers(app, user))
    assert response.status_code == status


async def test_write_requires_write_permission(client, app, session):
    user = await create_user(session, perms=["user:read"])
    payload = {"email": "new@example.com", "password": "password123"}
    denied = await client.post("/users", json=payload, headers=auth_headers(app, user))
    assert denied.status_code == 403
    writer = await create_user(session, email="w@example.com", perms=["user:write"])
    allowed = await client.post("/users", json=payload, headers=auth_headers(app, writer))
    assert allowed.status_code == 201


async def test_missing_token_is_401(client):
    assert (await client.get("/users")).status_code == 401


async def test_any_of_semantics():
    principal = Principal(uuid4(), (), ("role:read",), "j", 0)
    assert await require_permission("user:read", "role:read")(principal) is principal
    with pytest.raises(ForbiddenError):
        await require_permission("user:read", "user:write")(principal)


async def test_denied_response_body(client, app, session):
    user = await create_user(session)
    response = await client.get("/roles", headers=auth_headers(app, user))
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"
