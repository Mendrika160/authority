import pytest

from tests.factories import auth_headers, create_user

PASSWORD = "password123"


async def make(client, headers, path, **body):
    response = await client.post(path, json=body, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


async def actor(app, session, email, perms):
    user = await create_user(session, email, perms=perms)
    return user, auth_headers(app, user)


@pytest.fixture
async def root(app, session):
    return (await actor(app, session, "root@example.com", ["*"]))[1]


@pytest.fixture
async def manager(app, session):
    return await actor(app, session, "mgr@example.com", ["role:write", "user:write", "doc:*"])


async def star_id(client, root):
    page = (await client.get("/permissions?limit=200", headers=root)).json()
    return next(item["id"] for item in page["items"] if item["name"] == "*")


async def make_superuser(client, root, email):
    user = await make(client, root, "/users", email=email, password=PASSWORD)
    role = await make(client, root, "/roles", name=f"super-{email}")
    star = await star_id(client, root)
    await client.post(f"/roles/{role['id']}/permissions/{star}", headers=root)
    await client.post(f"/users/{user['id']}/roles/{role['id']}", headers=root)
    return user


async def role_with(client, root, name, *perm_names):
    role = await make(client, root, "/roles", name=name)
    for perm_name in perm_names:
        perm = await make(client, root, "/permissions", name=perm_name)
        await client.post(f"/roles/{role['id']}/permissions/{perm['id']}", headers=root)
    return role


async def test_cannot_grant_permission_not_held(client, root, manager):
    _, headers = manager
    role = await make(client, root, "/roles", name="r")
    held = await make(client, root, "/permissions", name="doc:read")
    other = await make(client, root, "/permissions", name="billing:write")
    base = f"/roles/{role['id']}/permissions"
    assert (await client.post(f"{base}/{held['id']}", headers=headers)).status_code == 200
    assert (await client.post(f"{base}/{other['id']}", headers=headers)).status_code == 403
    assert (
        await client.put(base, json={"ids": [held["id"], other["id"]]}, headers=headers)
    ).status_code == 403


async def test_resource_wildcard_covers_matching_names(app, session, client, root):
    _, headers = await actor(app, session, "w@example.com", ["role:write", "doc:*"])
    role = await make(client, root, "/roles", name="r")
    inside = await make(client, root, "/permissions", name="doc:delete")
    outside = await make(client, root, "/permissions", name="user:delete")
    base = f"/roles/{role['id']}/permissions"
    assert (await client.post(f"{base}/{inside['id']}", headers=headers)).status_code == 200
    assert (await client.post(f"{base}/{outside['id']}", headers=headers)).status_code == 403


async def test_cannot_grant_wildcard_without_wildcard(app, session, client, root):
    _, headers = await actor(
        app, session, "w@example.com", ["role:write", "permission:write", "role:*"]
    )
    role = await make(client, root, "/roles", name="r")
    url = f"/roles/{role['id']}/permissions/{await star_id(client, root)}"
    assert (await client.post(url, headers=headers)).status_code == 403
    assert (await client.post(url, headers=root)).status_code == 200


async def test_permission_wildcard_management_requires_superuser(app, session, client, root):
    _, headers = await actor(app, session, "p@example.com", ["permission:write"])
    assert (
        await client.post("/permissions", json={"name": "*"}, headers=headers)
    ).status_code == 403
    star = {"id": await star_id(client, root)}
    plain = await make(client, root, "/permissions", name="doc:read")
    assert (
        await client.patch(f"/permissions/{star['id']}", json={"description": "x"}, headers=headers)
    ).status_code == 403
    assert (
        await client.patch(f"/permissions/{plain['id']}", json={"name": "*"}, headers=headers)
    ).status_code == 403
    assert (await client.delete(f"/permissions/{star['id']}", headers=headers)).status_code == 403
    assert (
        await client.post("/permissions", json={"name": "doc:x"}, headers=headers)
    ).status_code == 201


async def test_cannot_grant_unheld_role(client, root, manager):
    _, headers = manager
    target = await make(client, root, "/users", email="t@example.com", password=PASSWORD)
    safe = await role_with(client, root, "reader", "doc:read")
    risky = await role_with(client, root, "billing", "billing:write")
    base = f"/users/{target['id']}/roles"
    assert (await client.post(f"{base}/{safe['id']}", headers=headers)).status_code == 200
    assert (await client.post(f"{base}/{risky['id']}", headers=headers)).status_code == 403
    assert (
        await client.put(base, json={"ids": [safe["id"], risky["id"]]}, headers=headers)
    ).status_code == 403


async def test_admin_role_requires_wildcard(client, root, manager):
    _, headers = manager
    target = await make(client, root, "/users", email="t@example.com", password=PASSWORD)
    admin_role = await make(client, root, "/roles", name="admin")
    url = f"/users/{target['id']}/roles/{admin_role['id']}"
    assert (await client.post(url, headers=headers)).status_code == 403
    assert (await client.post(url, headers=root)).status_code == 200


async def test_cannot_change_own_roles(app, session, client, root):
    user, headers = await actor(app, session, "self@example.com", ["user:write", "doc:*"])
    role = await role_with(client, root, "reader", "doc:read")
    base = f"/users/{user.id}/roles"
    assert (await client.post(f"{base}/{role['id']}", headers=headers)).status_code == 403
    assert (await client.put(base, json={"ids": []}, headers=headers)).status_code == 403
    assert (await client.delete(f"{base}/{role['id']}", headers=headers)).status_code == 403


async def test_superuser_cannot_change_own_roles(client, root):
    me = (await client.get("/users/me", headers=root)).json()
    response = await client.put(f"/users/{me['id']}/roles", json={"ids": []}, headers=root)
    assert response.status_code == 403


async def test_superuser_users_protected_from_non_superusers(client, root, manager):
    _, headers = manager
    boss = await make_superuser(client, root, "boss@example.com")
    url = f"/users/{boss['id']}"
    assert (await client.patch(url, json={"is_active": False}, headers=headers)).status_code == 403
    assert (await client.delete(url, headers=headers)).status_code == 403
    assert (await client.patch(url, json={"is_active": False}, headers=root)).status_code == 200
    assert (await client.delete(url, headers=root)).status_code == 204


async def test_ordinary_users_still_manageable(client, root, manager):
    _, headers = manager
    target = await make(client, root, "/users", email="t@example.com", password=PASSWORD)
    assert (
        await client.patch(f"/users/{target['id']}", json={"is_active": False}, headers=headers)
    ).status_code == 200
    assert (await client.delete(f"/users/{target['id']}", headers=headers)).status_code == 204
