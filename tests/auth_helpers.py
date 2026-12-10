import httpx

CREDENTIALS = {"email": "user@example.com", "password": "password123"}


async def login(client: httpx.AsyncClient, credentials: dict[str, str] = CREDENTIALS) -> dict:
    response = await client.post("/auth/login", json=credentials)
    assert response.status_code == 200, response.text
    return response.json()


async def register_and_login(client: httpx.AsyncClient) -> dict:
    response = await client.post("/auth/register", json=CREDENTIALS)
    assert response.status_code == 201, response.text
    return await login(client)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
