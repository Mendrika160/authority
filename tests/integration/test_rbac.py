import uuid

import pytest

from tests.factories import auth_headers, create_user


@pytest.fixture
async def admin(app, session):
    user = await create_user(session, "admin@example.com", perms=["*"])
    return auth_headers(app, user)


async def make(client, headers, path, **body):
    response = await client.post(path, json=body, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


async def test_permission_crud(client, admin):
    created = await make(client, admin, "/permissions", name="doc:read", description="d")
    url = f"/permissions/{created['id']}"
    assert (await client.get(url, headers=admin)).json()["name"] == "doc:read"
    patched = await client.patch(url, json={"description": "new"}, headers=admin)
    assert patched.status_code == 200
    assert patched.json()["description"] == "new"
    assert patched.json()["name"] == "doc:read"
    assert (await client.delete(url, headers=admin)).status_code == 204
    assert (await client.get(url, headers=admin)).status_code == 404


async def test_role_crud(client, admin):
    created = await make(client, admin, "/roles", name="editor")
    assert created["permissions"] == []
    url = f"/roles/{created['id']}"
    patched = await client.patch(url, json={"name": "writer"}, headers=admin)
    assert patched.json()["name"] == "writer"
    assert (await client.delete(url, headers=admin)).status_code == 204
    assert (await client.get(url, headers=admin)).status_code == 404


async def test_user_crud(client, admin):
    created = await make(client, admin, "/users", email="new@example.com", password="password123")
    assert created["email"] == "new@example.com"
    assert "password" not in created and "password_hash" not in created
    url = f"/users/{created['id']}"
    patched = await client.patch(url, json={"is_active": False}, headers=admin)
    assert patched.json()["is_active"] is False
    assert (await client.delete(url, headers=admin)).status_code == 204
    assert (await client.get(url, headers=admin)).status_code == 404


async def test_pagination_totals(client, admin):
    baseline = (await client.get("/roles", headers=admin)).json()["total"]
    for index in range(5):
        await make(client, admin, "/roles", name=f"role{index}")
    total = baseline + 5
    page = (await client.get("/roles?offset=0&limit=2", headers=admin)).json()
    assert page["total"] == total and page["offset"] == 0 and page["limit"] == 2
    assert len(page["items"]) == 2
    tail = (await client.get(f"/roles?offset={total - 1}&limit=2", headers=admin)).json()
    assert tail["total"] == total and len(tail["items"]) == 1
    assert (await client.get("/roles?limit=0", headers=admin)).status_code == 422
    assert (await client.get("/roles?offset=-1", headers=admin)).status_code == 422


@pytest.mark.parametrize(
    ("path", "first", "second"),
    [
        ("/roles", {"name": "dup"}, {"name": "dup"}),
        ("/permissions", {"name": "doc:read"}, {"name": "doc:read"}),
        (
            "/users",
            {"email": "dup@example.com", "password": "password123"},
            {"email": "dup@example.com", "password": "password456"},
        ),
    ],
)
async def test_duplicate_create_conflicts(client, admin, path, first, second):
    await make(client, admin, path, **first)
    response = await client.post(path, json=second, headers=admin)
    assert response.status_code == 409
    assert response.json()["code"]


async def test_duplicate_update_conflicts(client, admin):
    await make(client, admin, "/roles", name="one")
    other = await make(client, admin, "/roles", name="two")
    response = await client.patch(f"/roles/{other['id']}", json={"name": "one"}, headers=admin)
    assert response.status_code == 409


@pytest.mark.parametrize("name", ["Doc:Read", "doc", "doc:read:x", "doc:", ":read", "doc read", ""])
async def test_invalid_permission_names_rejected(client, admin, name):
    response = await client.post("/permissions", json={"name": name}, headers=admin)
    assert response.status_code == 422


@pytest.mark.parametrize("name", ["doc:*", "doc_x:read_all", "a_b:*_c"])
async def test_valid_permission_names_accepted(client, admin, name):
    response = await client.post("/permissions", json={"name": name}, headers=admin)
    assert response.status_code == 201


async def test_invalid_permission_name_on_update(client, admin):
    created = await make(client, admin, "/permissions", name="doc:read")
    response = await client.patch(
        f"/permissions/{created['id']}", json={"name": "BAD"}, headers=admin
    )
    assert response.status_code == 422


async def test_invalid_email_and_short_password_rejected(client, admin):
    bad_email = await client.post(
        "/users", json={"email": "nope", "password": "password123"}, headers=admin
    )
    short = await client.post(
        "/users", json={"email": "a@example.com", "password": "short"}, headers=admin
    )
    assert bad_email.status_code == 422 and short.status_code == 422


async def test_missing_resources_404(client, admin):
    missing = uuid.uuid4()
    for path in ("users", "roles", "permissions"):
        assert (await client.get(f"/{path}/{missing}", headers=admin)).status_code == 404
        assert (await client.delete(f"/{path}/{missing}", headers=admin)).status_code == 404
    assert (await client.get("/users/not-a-uuid", headers=admin)).status_code == 422


async def test_unauthenticated_is_401(client):
    assert (await client.get("/roles")).status_code == 401


@pytest.mark.parametrize("resource", ["user", "role", "permission"])
async def test_requires_permission(app, session, client, resource):
    reader = auth_headers(
        app, await create_user(session, "r@example.com", perms=[f"{resource}:read"])
    )
    nobody = auth_headers(app, await create_user(session, "n@example.com", perms=["other:read"]))
    path = f"/{resource}s"
    assert (await client.get(path, headers=reader)).status_code == 200
    assert (await client.get(path, headers=nobody)).status_code == 403
    body = {
        "user": {"email": "x@example.com", "password": "password123"},
        "role": {"name": "x"},
        "permission": {"name": "x:y"},
    }[resource]
    assert (await client.post(path, json=body, headers=reader)).status_code == 403
    assert (await client.post(path, json=body, headers=nobody)).status_code == 403


async def test_resource_wildcard_grants_access(app, session, client):
    headers = auth_headers(app, await create_user(session, "w@example.com", perms=["role:*"]))
    assert (await client.post("/roles", json={"name": "x"}, headers=headers)).status_code == 201
    assert (await client.get("/users", headers=headers)).status_code == 403


async def test_role_permission_assignment(client, admin):
    role = await make(client, admin, "/roles", name="editor")
    read = await make(client, admin, "/permissions", name="doc:read")
    write = await make(client, admin, "/permissions", name="doc:write")
    base = f"/roles/{role['id']}/permissions"

    added = await client.post(f"{base}/{read['id']}", headers=admin)
    assert [p["name"] for p in added.json()["permissions"]] == ["doc:read"]
    again = await client.post(f"{base}/{read['id']}", headers=admin)
    assert len(again.json()["permissions"]) == 1

    replaced = await client.put(base, json={"ids": [write["id"]]}, headers=admin)
    assert [p["name"] for p in replaced.json()["permissions"]] == ["doc:write"]

    both = await client.put(
        base, json={"ids": [read["id"], write["id"], read["id"]]}, headers=admin
    )
    assert len(both.json()["permissions"]) == 2

    removed = await client.delete(f"{base}/{read['id']}", headers=admin)
    assert [p["name"] for p in removed.json()["permissions"]] == ["doc:write"]

    cleared = await client.put(base, json={"ids": []}, headers=admin)
    assert cleared.json()["permissions"] == []
    assert (await client.get(f"/roles/{role['id']}", headers=admin)).json()["permissions"] == []


async def test_remove_unattached_permission_is_idempotent(client, admin):
    role = await make(client, admin, "/roles", name="editor")
    perm = await make(client, admin, "/permissions", name="doc:read")
    url = f"/roles/{role['id']}/permissions/{perm['id']}"
    for _ in range(2):
        response = await client.delete(url, headers=admin)
        assert response.status_code == 200
        assert response.json()["permissions"] == []


@pytest.mark.parametrize(
    ("path", "make_body", "patch_body"),
    [
        ("/users", {"email": "n@example.com", "password": "password123"}, {"email": None}),
        ("/users", {"email": "n@example.com", "password": "password123"}, {"is_active": None}),
        ("/users", {"email": "n@example.com", "password": "password123"}, {"password": None}),
        ("/roles", {"name": "r"}, {"name": None}),
        ("/permissions", {"name": "a:b"}, {"name": None}),
    ],
)
async def test_update_rejects_explicit_null(client, admin, path, make_body, patch_body):
    created = await make(client, admin, path, **make_body)
    response = await client.patch(f"{path}/{created['id']}", json=patch_body, headers=admin)
    assert response.status_code == 422


async def test_update_allows_null_description(client, admin):
    created = await make(client, admin, "/roles", name="r", description="d")
    response = await client.patch(
        f"/roles/{created['id']}", json={"description": None}, headers=admin
    )
    assert response.status_code == 200
    assert response.json()["description"] is None


async def test_password_length_bounds(client, admin):
    body = {"email": "a@example.com"}
    too_long = await client.post("/users", json={**body, "password": "x" * 129}, headers=admin)
    assert too_long.status_code == 422
    created = await make(client, admin, "/users", **body, password="x" * 128)
    long_patch = await client.patch(
        f"/users/{created['id']}", json={"password": "x" * 129}, headers=admin
    )
    assert long_patch.status_code == 422


async def test_assignment_unknown_ids_404(client, admin):
    role = await make(client, admin, "/roles", name="editor")
    ghost = str(uuid.uuid4())
    base = f"/roles/{role['id']}/permissions"
    assert (await client.post(f"{base}/{ghost}", headers=admin)).status_code == 404
    assert (await client.delete(f"{base}/{ghost}", headers=admin)).status_code == 404
    assert (await client.put(base, json={"ids": [ghost]}, headers=admin)).status_code == 404
    assert (
        await client.post(f"/roles/{ghost}/permissions/{ghost}", headers=admin)
    ).status_code == 404


async def test_user_role_assignment(client, admin):
    user = await make(client, admin, "/users", email="u@example.com", password="password123")
    editor = await make(client, admin, "/roles", name="editor")
    viewer = await make(client, admin, "/roles", name="viewer")
    base = f"/users/{user['id']}/roles"

    added = await client.post(f"{base}/{editor['id']}", headers=admin)
    assert [r["name"] for r in added.json()["roles"]] == ["editor"]

    replaced = await client.put(base, json={"ids": [viewer["id"]]}, headers=admin)
    assert [r["name"] for r in replaced.json()["roles"]] == ["viewer"]

    removed = await client.delete(f"{base}/{viewer['id']}", headers=admin)
    assert removed.json()["roles"] == []
    ghost = str(uuid.uuid4())
    assert (await client.post(f"{base}/{ghost}", headers=admin)).status_code == 404


async def test_assignment_requires_write_permission(app, session, client, admin):
    role = await make(client, admin, "/roles", name="editor")
    reader = auth_headers(app, await create_user(session, "r@example.com", perms=["role:read"]))
    response = await client.put(
        f"/roles/{role['id']}/permissions", json={"ids": []}, headers=reader
    )
    assert response.status_code == 403


async def test_role_delete_cascades_assignments(client, admin):
    user = await make(client, admin, "/users", email="u@example.com", password="password123")
    role = await make(client, admin, "/roles", name="editor")
    perm = await make(client, admin, "/permissions", name="doc:read")
    await client.post(f"/roles/{role['id']}/permissions/{perm['id']}", headers=admin)
    await client.post(f"/users/{user['id']}/roles/{role['id']}", headers=admin)

    assert (await client.delete(f"/roles/{role['id']}", headers=admin)).status_code == 204
    assert (await client.get(f"/users/{user['id']}", headers=admin)).json()["roles"] == []
    assert (await client.get(f"/permissions/{perm['id']}", headers=admin)).status_code == 200


async def test_permission_delete_removes_from_roles(client, admin):
    role = await make(client, admin, "/roles", name="editor")
    perm = await make(client, admin, "/permissions", name="doc:read")
    await client.post(f"/roles/{role['id']}/permissions/{perm['id']}", headers=admin)
    assert (await client.delete(f"/permissions/{perm['id']}", headers=admin)).status_code == 204
    assert (await client.get(f"/roles/{role['id']}", headers=admin)).json()["permissions"] == []


async def test_new_permissions_reflected_in_new_tokens(client, admin):
    user = await make(client, admin, "/users", email="u@example.com", password="password123")
    role = await make(client, admin, "/roles", name="editor")
    perm = await make(client, admin, "/permissions", name="role:read")
    credentials = {"email": "u@example.com", "password": "password123"}

    before = (await client.post("/auth/login", json=credentials)).json()["access_token"]
    headers = {"Authorization": f"Bearer {before}"}
    assert (await client.get("/roles", headers=headers)).status_code == 403

    await client.post(f"/roles/{role['id']}/permissions/{perm['id']}", headers=admin)
    await client.post(f"/users/{user['id']}/roles/{role['id']}", headers=admin)

    assert (await client.get("/roles", headers=headers)).status_code == 403
    after = (await client.post("/auth/login", json=credentials)).json()["access_token"]
    fresh = {"Authorization": f"Bearer {after}"}
    assert (await client.get("/roles", headers=fresh)).status_code == 200
    introspected = await client.post("/introspect", json={"token": after})
    body = introspected.json()
    assert body["active"] is True
    assert body["roles"] == ["editor"] and body["perms"] == ["role:read"]
