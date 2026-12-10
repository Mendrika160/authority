# Authority

Authentication and authorization service built with FastAPI. Issues RS256 JWTs, manages roles and permissions, and exposes JWKS and introspection endpoints so any application can delegate access control to it.

## Run

```bash
cp .env.example .env
```

Fill in `.env` (no secret has a default; compose refuses to start if one is missing). Use URL-safe characters for the database and Redis passwords, for example `openssl rand -hex 24`.

```bash
docker compose up --build
```

The API listens on `http://localhost:8000` (docs at `/docs`). Migrations run in the one-shot `migrate` service before the API starts. An RSA key is generated once into a persistent volume. Set `ADMIN_EMAIL` and `ADMIN_PASSWORD`, then seed the admin account:

```bash
docker compose exec api python -m scripts.seed
```

## Develop

Enable the secret guard once per clone: `git config core.hooksPath .githooks`. It blocks `.env`, key files and hardcoded passwords from being committed.

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

Tests run without Docker (SQLite and fakeredis).

## Endpoints

| Method and path | Purpose |
|---|---|
| POST `/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout` | Authentication, refresh rotation with reuse detection |
| GET `/users/me` | Current user |
| `/users`, `/roles`, `/permissions` | CRUD guarded by `<resource>:read` and `<resource>:write` |
| PUT `/users/{id}/roles`, PUT `/roles/{id}/permissions` | Replace assignments |
| POST, DELETE `/users/{id}/roles/{role_id}`, `/roles/{id}/permissions/{permission_id}` | Add or remove one assignment |
| POST `/introspect` | Token introspection for other services |
| GET `/.well-known/jwks.json` | Public keys to verify tokens locally |
| GET `/health` | Database and Redis status |

## Protecting another service

Verify the access token with the public key from `/.well-known/jwks.json` (RS256, check `iss` and `aud`), then read `roles` and `perms` from the claims. Or call `/introspect` to also honour revocation.

Permission names follow `resource:action`. `*` and `resource:*` act as wildcards.

## Security notes

- Access tokens are stateless: they stay valid until they expire, even after the user is deactivated. Keep `ACCESS_TTL_SECONDS` short.
- `/introspect` is unauthenticated; do not expose it beyond the network that needs it.
- A signing key is required in production (`ENVIRONMENT` other than `dev` or `test`); the compose setup generates one into a volume.
- Behind a reverse proxy set `FORWARDED_ALLOW_IPS` to the proxy address so client IPs are trusted correctly.
- The seeded admin password must be at least 12 characters.
