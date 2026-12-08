import json
from io import BytesIO
from time import time
from urllib.error import URLError
from urllib.request import OpenerDirector

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.main import app

ISSUER = "https://clerk.example.test"
ORIGIN = "http://localhost:3000"


@pytest.fixture
def clerk(monkeypatch, client):
    settings = {
        "clerk_issuer": ISSUER,
        "clerk_jwks_url": ISSUER + "/.well-known/jwks.json",
        "clerk_authorized_parties": (ORIGIN,),
        "clerk_audience": None,
    }
    from app.core.clerk import ClerkVerifier
    from app.core.config import Settings

    verifier = ClerkVerifier(Settings(_env_file=None, **settings))
    monkeypatch.setattr(app.state, "clerk_verifier", verifier)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    first = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwks = {"keys": [dict(first, kid="first", alg="RS256", use="sig")]}
    calls = []

    def open_jwks(self, request, **kwargs):
        calls.append(request.full_url)
        assert request.full_url == settings["clerk_jwks_url"]
        return BytesIO(json.dumps(jwks).encode())

    monkeypatch.setattr(OpenerDirector, "open", open_jwks)
    return client, verifier, key, jwks, calls


def token(key, kid="first", **overrides):
    now = int(time())
    claims = {
        "iss": ISSUER, "azp": ORIGIN, "sub": "user_synthetic", "sid": "sess_synthetic",
        "iat": now - 5, "nbf": now - 5, "exp": now + 60,
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


def auth_me(client, bearer_token):
    return client.get("/auth/me", headers={"Authorization": f"Bearer {bearer_token}"})


def test_identity_and_signing_key_cache(clerk):
    client, _, key, _, calls = clerk
    for _ in range(2):
        response = auth_me(client, token(key))
        assert response.status_code == 200
        assert response.json() == {"clerk_user_id": "user_synthetic"}
        assert response.headers["cache-control"] == "no-store"
    assert len(calls) == 1


@pytest.mark.parametrize("overrides", [
    {"iss": "https://other.example.test"}, {"azp": "https://other.example.test"},
    {"azp": None}, {"sub": ""}, {"sid": None}, {"sts": "pending"}, {"nbf": 4_000_000_000},
    {"exp": None}, {"aud": "unexpected"},
])
def test_invalid_claims(clerk, overrides):
    client, _, key, _, _ = clerk
    response = auth_me(client, token(key, **overrides))
    assert response.status_code == 401
    assert response.json()["code"] == "AUTH_REQUIRED"


def test_configured_audience(clerk):
    client, verifier, key, _, _ = clerk
    verifier.audience = "voxflow-api"
    assert auth_me(client, token(key, aud="voxflow-api")).status_code == 200
    assert auth_me(client, token(key, aud="other-api")).status_code == 401
    assert auth_me(client, token(key)).status_code == 401


def test_missing_malformed_and_expired_tokens(clerk):
    client, _, key, _, _ = clerk
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Basic test"}).status_code == 401
    assert auth_me(client, "malformed").status_code == 401
    response = auth_me(client, token(key, exp=int(time()) - 1))
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["code"] == "SESSION_EXPIRED"
    assert response.json()["request_id"]


def test_rejects_invalid_signature_and_algorithm(clerk):
    client, _, _, _, _ = clerk
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert auth_me(client, token(other)).status_code == 401
    symmetric = jwt.encode({"sub": "user_synthetic"}, "x" * 32, algorithm="HS256", headers={"kid": "first"})
    assert auth_me(client, symmetric).status_code == 401


def test_unknown_key_refresh_and_cooldown(clerk, monkeypatch):
    client, verifier, key, jwks, calls = clerk
    assert auth_me(client, token(key)).status_code == 200
    for _ in range(2):
        assert auth_me(client, token(key, kid="unknown")).status_code == 401
    assert len(calls) == 1

    rotated = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new_key = jwt.algorithms.RSAAlgorithm.to_jwk(rotated.public_key(), as_dict=True)
    jwks["keys"] = [dict(new_key, kid="rotated", alg="RS256", use="sig")]
    monkeypatch.setattr(verifier.keys, "cooldown_duration", 0)
    assert auth_me(client, token(rotated, kid="rotated")).status_code == 200
    assert len(calls) == 2


def test_jwks_outage_is_redacted(clerk, monkeypatch):
    client, _, key, _, _ = clerk

    def unreachable(*args, **kwargs):
        raise URLError("private upstream diagnostics")

    monkeypatch.setattr(OpenerDirector, "open", unreachable)
    response = auth_me(client, token(key))
    assert response.status_code == 503
    assert response.json()["code"] == "SERVICE_UNAVAILABLE"
    assert "private upstream diagnostics" not in response.text
