import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.core.config import Settings


class KeyStore:
    def __init__(self, private_key: rsa.RSAPrivateKey) -> None:
        self._private_key = private_key
        self.public_key = private_key.public_key()
        self._jwk = RSAAlgorithm.to_jwk(self.public_key, as_dict=True)
        self.kid = self._thumbprint()

    @classmethod
    def generate(cls) -> "KeyStore":
        return cls(rsa.generate_private_key(public_exponent=65537, key_size=2048))

    @classmethod
    def from_pem(cls, pem: str | bytes) -> "KeyStore":
        data = pem.encode() if isinstance(pem, str) else pem
        return cls(serialization.load_pem_private_key(data, password=None))

    @classmethod
    def from_settings(cls, settings: Settings) -> "KeyStore":
        if settings.private_key_pem:
            return cls.from_pem(settings.private_key_pem)
        if settings.private_key_path:
            return cls.from_pem(Path(settings.private_key_path).read_bytes())
        if settings.environment not in {"dev", "test"}:
            raise RuntimeError("A private key must be configured outside dev/test")
        return cls.generate()

    @property
    def private_pem(self) -> bytes:
        return self._private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def _thumbprint(self) -> str:
        required = {k: self._jwk[k] for k in ("e", "kty", "n")}
        digest = hashlib.sha256(
            json.dumps(required, separators=(",", ":"), sort_keys=True).encode()
        ).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    def jwks(self) -> dict:
        return {"keys": [{**self._jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}]}
