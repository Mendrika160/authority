import base64
import hashlib
import hmac
import json
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from app.core.config import Settings
from app.core.errors import UnauthorizedError
from app.core.keys import KeyStore
from app.core.tokens import TokenService


def forge(keys: KeyStore, **overrides) -> str:
    now = int(time.time())
    payload = {
        "sub": "user-1",
        "iss": "authority",
        "aud": "authority-clients",
        "iat": now,
        "exp": now + 60,
        "jti": "abc",
        "typ": "access",
        **overrides,
    }
    payload = {k: v for k, v in payload.items() if v is not None}
    return jwt.encode(payload, keys.private_pem, algorithm="RS256", headers={"kid": keys.kid})


def test_kid_is_rfc7638_thumbprint(keys: KeyStore):
    jwk = keys.jwks()["keys"][0]
    canonical = json.dumps(
        {"e": jwk["e"], "kty": jwk["kty"], "n": jwk["n"]}, separators=(",", ":"), sort_keys=True
    )
    digest = hashlib.sha256(canonical.encode()).digest()
    assert keys.kid == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert jwk["kid"] == keys.kid and jwk["use"] == "sig" and jwk["alg"] == "RS256"
    assert "d" not in jwk


def test_from_settings_loads_pem_and_path(keys: KeyStore, settings: Settings, tmp_path):
    from_env = KeyStore.from_settings(
        settings.model_copy(update={"private_key_pem": keys.private_pem.decode()})
    )
    path = tmp_path / "key.pem"
    path.write_bytes(keys.private_pem)
    from_file = KeyStore.from_settings(settings.model_copy(update={"private_key_path": str(path)}))
    assert from_env.kid == from_file.kid == keys.kid


def test_from_settings_generates_distinct_keys(settings: Settings):
    assert KeyStore.from_settings(settings).kid != KeyStore.from_settings(settings).kid


@pytest.mark.parametrize("environment", ["prod", "staging"])
def test_from_settings_requires_key_outside_dev(settings: Settings, environment):
    with pytest.raises(RuntimeError):
        KeyStore.from_settings(settings.model_copy(update={"environment": environment}))


@pytest.mark.parametrize("environment", ["dev", "test"])
def test_from_settings_generates_in_dev_and_test(settings: Settings, environment):
    assert KeyStore.from_settings(settings.model_copy(update={"environment": environment})).kid


def test_from_settings_prod_with_key_ok(keys: KeyStore, settings: Settings):
    prod = settings.model_copy(
        update={"environment": "prod", "private_key_pem": keys.private_pem.decode()}
    )
    assert KeyStore.from_settings(prod).kid == keys.kid


def test_access_roundtrip(token_service: TokenService, keys: KeyStore):
    user_id = uuid.uuid4()
    token, issued = token_service.issue_access(user_id, ["admin"], ["user:read"])
    assert jwt.get_unverified_header(token) == {"alg": "RS256", "typ": "JWT", "kid": keys.kid}
    decoded = token_service.decode(token, "access")
    assert decoded == issued
    assert decoded.sub == str(user_id)
    assert decoded.roles == ["admin"] and decoded.perms == ["user:read"]


def test_refresh_family_preserved_and_generated(token_service: TokenService):
    family = uuid.uuid4()
    _, kept = token_service.issue_refresh(uuid.uuid4(), family)
    _, fresh = token_service.issue_refresh(uuid.uuid4())
    assert kept.family == str(family)
    assert fresh.family and fresh.family != kept.family
    assert kept.typ == "refresh"


def test_jti_unique(token_service: TokenService):
    first = token_service.issue_access(uuid.uuid4(), [], [])[1]
    second = token_service.issue_access(uuid.uuid4(), [], [])[1]
    assert first.jti != second.jti


def test_wrong_typ_rejected(token_service: TokenService):
    refresh, _ = token_service.issue_refresh(uuid.uuid4())
    with pytest.raises(UnauthorizedError):
        token_service.decode(refresh, "access")


def test_expired_rejected(token_service: TokenService, keys: KeyStore):
    with pytest.raises(UnauthorizedError):
        token_service.decode(forge(keys, exp=int(time.time()) - 10), "access")


def test_wrong_audience_rejected(token_service: TokenService, keys: KeyStore):
    with pytest.raises(UnauthorizedError):
        token_service.decode(forge(keys, aud="someone-else"), "access")


def test_wrong_issuer_rejected(token_service: TokenService, keys: KeyStore):
    with pytest.raises(UnauthorizedError):
        token_service.decode(forge(keys, iss="evil"), "access")


def test_missing_claim_rejected(token_service: TokenService, keys: KeyStore):
    with pytest.raises(UnauthorizedError):
        token_service.decode(forge(keys, jti=None), "access")


def test_tampered_payload_rejected(token_service: TokenService):
    token, _ = token_service.issue_access(uuid.uuid4(), [], [])
    header, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["perms"] = ["*"]
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(UnauthorizedError):
        token_service.decode(f"{header}.{forged}.{signature}", "access")


def test_foreign_key_signature_rejected(token_service: TokenService):
    other = KeyStore.generate()
    with pytest.raises(UnauthorizedError):
        token_service.decode(forge(other), "access")


def test_alg_none_rejected(token_service: TokenService):
    token = jwt.encode(
        {"sub": "x", "jti": "j", "typ": "access", "exp": int(time.time()) + 60}, None, "none"
    )
    with pytest.raises(UnauthorizedError):
        token_service.decode(token, "access")


def test_hs256_with_public_key_rejected(token_service: TokenService, keys: KeyStore):
    public_pem = keys.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    now = int(time.time())
    payload = {
        "sub": "x",
        "iss": "authority",
        "aud": "authority-clients",
        "iat": now,
        "exp": now + 60,
        "jti": "j",
        "typ": "access",
    }
    segments = [
        base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=")
        for part in ({"alg": "HS256", "typ": "JWT", "kid": keys.kid}, payload)
    ]
    signing_input = b".".join(segments)
    signature = hmac.new(public_pem, signing_input, hashlib.sha256).digest()
    token = (signing_input + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode()
    with pytest.raises(UnauthorizedError):
        token_service.decode(token, "access")


def test_refresh_without_family_rejected(token_service: TokenService, keys: KeyStore):
    with pytest.raises(UnauthorizedError):
        token_service.decode(forge(keys, typ="refresh"), "refresh")


def test_garbage_rejected(token_service: TokenService):
    with pytest.raises(UnauthorizedError):
        token_service.decode("not.a.token", "access")
