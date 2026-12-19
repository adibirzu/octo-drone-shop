import secrets
import time
from contextlib import asynccontextmanager
from http.cookies import SimpleCookie
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from server.auth_security import SESSION_COOKIE_NAME
from server.database import Base
from server.modules import sso

pytestmark = [pytest.mark.unit, pytest.mark.security]
ISSUER = "https://cp.example.test"
SHOP = "https://shop.example.test"
CALLBACK = "/api/auth/sso/callback"
JWKS = f"{ISSUER}/api/auth/google/shop/jwks"


@pytest.fixture
def handoff(monkeypatch, app_factory, tmp_path):
    monkeypatch.setenv("SHOP_GOOGLE_HANDOFF_ISSUER", ISSUER)
    monkeypatch.setenv("SHOP_GOOGLE_HANDOFF_REDIRECT_URI", SHOP + CALLBACK)
    monkeypatch.setenv("AUTH_TOKEN_SECRET", secrets.token_urlsafe(32))
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update(kid=secrets.token_urlsafe(16), alg="ES256", use="sig")
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session, session.begin():
            class Db:
                async def execute(self, statement):
                    return session.execute(statement)

            yield Db()

    monkeypatch.setattr(sso, "get_db", get_db)
    monkeypatch.setattr(sso, "_JWKS_CACHE", {})
    upsert = AsyncMock(return_value={"id": 1, "username": "shop-user", "role": "user"})
    monkeypatch.setattr(sso, "_upsert_sso_user", upsert)

    with respx.mock(assert_all_called=False) as provider, TestClient(app_factory(sso.router), base_url=SHOP) as client:
        route = provider.get(JWKS).respond(200, json={"keys": [jwk]})
        yield client, provider, route, key, jwk, upsert

    engine.dispose()


def _start(client):
    response = client.get("/api/auth/sso/login", params={"provider": "google"}, follow_redirects=False)
    assert response.status_code == 303
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}" == ISSUER
    assert location.path == "/api/auth/google/start"
    query = parse_qs(location.query)
    assert query["return_to"] == [SHOP + CALLBACK]
    cookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])
    state_cookie = cookie["__Host-octo_shop_google_nonce"]
    assert state_cookie["secure"] and state_cookie["httponly"] and state_cookie["path"] == "/"
    return query["shop_nonce"][0], state_cookie.value


def _ticket(key, jwk, nonce, **changes):
    now = int(time.time())
    claims = {
        "iss": ISSUER, "aud": "octodemo:shop", "sub": "provider-subject", "email": "shop-user@example.test",
        "name": "Shop user", "kind": "google_login", "provider": "google",
        "iat": now, "exp": now + 90, "nonce": nonce, "jti": secrets.token_urlsafe(32),
    }
    claims.update(changes)
    return jwt.encode(claims, key, algorithm="ES256", headers={"kid": jwk["kid"], "typ": "shop-google-handoff+jwt"})


def test_shop_consumes_handoff_once_across_clients(handoff, app_factory):
    client, _, route, key, jwk, upsert = handoff
    nonce, state = _start(client)
    ticket = _ticket(key, jwk, nonce)
    authenticated = client.post(CALLBACK, data={"google_ticket": ticket}, follow_redirects=False)
    assert authenticated.status_code == 303
    assert authenticated.headers["location"] == "/"
    assert SESSION_COOKIE_NAME in authenticated.cookies

    with TestClient(app_factory(sso.router), base_url=SHOP) as another:
        another.cookies.set("__Host-octo_shop_google_nonce", state)
        replay = another.post(CALLBACK, data={"google_ticket": ticket}, follow_redirects=False)
        renewed = another.post(CALLBACK, data={"google_ticket": _ticket(key, jwk, nonce)}, follow_redirects=False)
    assert replay.headers["location"] == renewed.headers["location"] == "/login?sso_error=invalid_ticket"
    assert SESSION_COOKIE_NAME not in replay.cookies
    assert SESSION_COOKIE_NAME not in renewed.cookies
    assert route.called
    upsert.assert_awaited_once()


@pytest.mark.parametrize("changes", [
    {"iss": "https://other.example.test"}, {"aud": "octodemo:ops"},
    {"aud": ["octodemo:shop", "octodemo:ops"]}, {"exp": 1}, {"iat": True},
    {"nonce": "browser-mismatch"}, {"jti": ""}, {"kind": "session"},
])
def test_shop_rejects_mismatched_ticket_claims(handoff, changes):
    client, _, _, key, jwk, upsert = handoff
    nonce, _ = _start(client)
    claims = dict(changes)
    ticket = _ticket(key, jwk, claims.pop("nonce", nonce), **claims)
    response = client.post(CALLBACK, data={"google_ticket": ticket}, follow_redirects=False)
    assert response.headers["location"] == "/login?sso_error=invalid_ticket"
    assert SESSION_COOKIE_NAME not in response.cookies
    upsert.assert_not_awaited()


def test_shop_rejects_symmetric_and_query_string_tickets(handoff, monkeypatch):
    client, _, route, key, jwk, upsert = handoff
    nonce, _ = _start(client)
    synthetic_key = secrets.token_urlsafe(32)
    monkeypatch.setenv("OCTODEMO_SSO_COOKIE_SECRET", synthetic_key)
    symmetric = jwt.encode({"iss": ISSUER, "aud": "octodemo:shop"}, synthetic_key, algorithm="HS256")
    failure = client.post(CALLBACK, data={"google_ticket": symmetric}, follow_redirects=False)
    legacy = client.get(CALLBACK, params={"google_ticket": _ticket(key, jwk, nonce)}, follow_redirects=False)
    assert failure.headers["location"] == legacy.headers["location"] == "/login?sso_error=invalid_ticket"
    assert not route.called
    upsert.assert_not_awaited()


def test_shop_does_not_follow_jwks_redirects(handoff):
    client, provider, route, key, jwk, upsert = handoff
    nonce, _ = _start(client)
    route.mock(return_value=httpx.Response(302, headers={"Location": "https://other.example.test/keys"}))
    other = provider.get("https://other.example.test/keys").respond(200, json={"keys": [jwk]})
    failure = client.post(CALLBACK, data={"google_ticket": _ticket(key, jwk, nonce)}, follow_redirects=False)
    assert failure.headers["location"] == "/login?sso_error=invalid_ticket"
    assert not other.called
    upsert.assert_not_awaited()


def test_google_start_rejects_an_unregistered_shop_origin(handoff):
    client, _, route, _, _, upsert = handoff
    response = client.get("/api/auth/sso/login", params={"provider": "google"},
                          headers={"Host": "alias.example.test"}, follow_redirects=False)
    assert response.status_code == 400
    assert "set-cookie" not in response.headers
    assert not route.called
    upsert.assert_not_awaited()


def test_shop_rejects_ticket_from_an_untrusted_key(handoff):
    client, _, route, _, jwk, upsert = handoff
    nonce, _ = _start(client)
    other_key = ec.generate_private_key(ec.SECP256R1())
    ticket = _ticket(other_key, jwk, nonce)
    failure = client.post(CALLBACK, data={"google_ticket": ticket}, follow_redirects=False)
    assert failure.headers["location"] == "/login?sso_error=invalid_ticket"
    assert SESSION_COOKIE_NAME not in failure.cookies
    assert route.called
    upsert.assert_not_awaited()
