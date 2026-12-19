import importlib
import time
from http.cookies import SimpleCookie
from unittest.mock import AsyncMock, Mock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from server import config
from server.auth_security import SESSION_COOKIE_NAME
from server.modules import sso

pytestmark = [pytest.mark.unit, pytest.mark.security]
DOMAIN = "https://idcs-example.identity.oraclecloud.com:443"
OCI_ISSUER = "https://identity.oraclecloud.com/"
_real_upsert = sso._upsert_sso_user


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def idcs(request, monkeypatch, app_factory, signing_key):
    domain, discovery, override = getattr(request, "param", (DOMAIN, OCI_ISSUER, ""))
    with monkeypatch.context() as env:
        env.setenv("IDCS_DOMAIN_URL", f"{domain}/")
        env.setenv("IDCS_ISSUER", override)
        env.setenv("IDCS_VERIFY_JWT", "true")
        env.setenv("IDCS_CLIENT_ID", uuid4().hex)
        env.setenv("IDCS_CLIENT_SECRET", uuid4().hex)
        env.setenv("IDCS_REDIRECT_URI", "https://shop.example.test/api/auth/sso/callback")
        settings = importlib.reload(config).Config()
    importlib.reload(config)

    monkeypatch.setattr(sso, "cfg", settings)
    monkeypatch.setattr(sso, "_JWKS_CACHE", {})
    monkeypatch.setattr(sso, "_ISSUER_CACHE", {}, raising=False)
    monkeypatch.setenv("AUTH_TOKEN_SECRET", uuid4().hex)
    monkeypatch.setattr(sso, "push_log", lambda *args, **kwargs: None)
    upsert = AsyncMock(return_value={"id": 1, "username": "customer", "email": "", "role": "customer"})
    monkeypatch.setattr(sso, "_upsert_sso_user", upsert)

    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    jwk["kid"] = "signing-key"

    with (
        respx.mock(assert_all_called=False) as provider,
        TestClient(app_factory(sso.router), base_url="https://shop.example.test") as client,
    ):
        metadata = provider.get(f"{domain}/.well-known/openid-configuration").respond(
            200, json={"issuer": discovery}
        )
        provider.get(f"{domain}/admin/v1/SigningCert/jwk").respond(200, json={"keys": [jwk]})
        exchange = provider.post(f"{domain}/oauth2/v1/token")

        userinfo = provider.get(f"{domain}/oauth2/v1/userinfo")

        def callback(changes=None, *, access_token=None):
            now = int(time.time())
            claims = {
                "sub": "customer",
                "email": "customer@example.test",
                "iss": discovery,
                "aud": settings.idcs_client_id,
                "iat": now - 60,
                "exp": now + 60,
            }
            for name, value in (changes or {}).items():
                if value is None:
                    claims.pop(name, None)
                else:
                    claims[name] = value
            token = jwt.encode(claims, signing_key, algorithm="RS256", headers={"kid": jwk["kid"]})
            tokens = {"id_token": token}
            if access_token is not None:
                tokens["access_token"] = access_token
            exchange.respond(200, json=tokens)
            login = client.get("/api/auth/sso/login", follow_redirects=False)
            assert login.status_code == 302
            state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
            return client.get(
                "/api/auth/sso/callback",
                params={"code": "authorization-code", "state": state},
                follow_redirects=False,
            )

        yield callback, metadata, upsert, userinfo


@pytest.mark.parametrize("idcs", [(DOMAIN, f"{DOMAIN}/", "")], indirect=True)
def test_callback_accepts_canonical_oci_issuer_and_caches_discovery(idcs):
    callback, metadata, _, _ = idcs
    for _ in range(2):
        response = callback({"iss": OCI_ISSUER})
        assert response.status_code == 302, response.text
        assert response.headers["location"] == "/"
        assert SESSION_COOKIE_NAME in response.cookies
    assert metadata.call_count == 1


@pytest.mark.parametrize("idcs", [(DOMAIN, f"{DOMAIN}/", "")], indirect=True)
@pytest.mark.parametrize("discovery_available", [True, False], ids=["tenant-issuer", "unavailable"])
@pytest.mark.parametrize(
    "issuer",
    [
        "https://identity.oraclecloud.com",
        "https://identity.oraclecloud.com/",
        "https://identity.oraclecloud.com:443",
        "https://identity.oraclecloud.com:443/",
    ],
)
def test_callback_accepts_oci_issuer_aliases_without_discovery_aliases(
    idcs, discovery_available, issuer
):
    callback, metadata, _, _ = idcs
    if not discovery_available:
        metadata.respond(503)

    response = callback({"iss": issuer})

    assert response.status_code == 302, response.text
    assert response.headers["location"] == "/"
    assert SESSION_COOKIE_NAME in response.cookies
    assert metadata.call_count == 1


@pytest.mark.parametrize(
    "idcs",
    [(DOMAIN, "https://issuer.example.test:443/tenant/", "")],
    indirect=True,
)
def test_callback_matches_discovery_issuer_across_default_port_and_slash(idcs):
    callback, _, _, _ = idcs
    response = callback({"iss": "https://issuer.example.test/tenant"})
    assert response.status_code == 302, response.text


@pytest.mark.parametrize(
    "idcs", [(DOMAIN, OCI_ISSUER, "https://override.example.test/")], indirect=True
)
def test_callback_uses_only_the_explicit_issuer_override(idcs):
    callback, metadata, _, _ = idcs
    response = callback({"iss": "https://override.example.test/"})
    assert response.status_code == 302, response.text
    assert callback().status_code == 401
    assert metadata.call_count == 0


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://evil.example/"},
        {"aud": "different-audience"},
        {"exp": 1},
        {"iat": "invalid"},
    ],
    ids=["issuer", "audience", "expiry", "issued-at"],
)
def test_callback_rejects_invalid_claims(idcs, claims):
    callback, _, upsert, _ = idcs
    response = callback(claims)
    assert response.status_code == 401, response.text
    assert SESSION_COOKIE_NAME not in response.cookies
    upsert.assert_not_awaited()


@pytest.mark.parametrize(
    "idcs",
    [("https://tenant.identity.oraclecloud.com.example.test", "https://issuer.example.test/", "")],
    indirect=True,
)
def test_callback_limits_canonical_oci_issuer_to_identity_domains(idcs):
    callback, _, _, _ = idcs
    response = callback({"iss": OCI_ISSUER})
    assert response.status_code == 401, response.text


def test_callback_uses_trusted_defaults_and_retries_when_discovery_is_unavailable(idcs):
    callback, metadata, _, _ = idcs
    metadata.respond(503)
    response = callback({"iss": DOMAIN.removesuffix(":443") + "/"})
    assert response.status_code == 302, response.text
    metadata.respond(200, json={"issuer": "https://issuer.example.test/"})
    response = callback({"iss": "https://issuer.example.test/"})
    assert response.status_code == 302, response.text


@pytest.mark.parametrize("field", ["email", "user_email", "preferred_username", "name"])
def test_callback_uses_bound_userinfo_email_for_subject_only_token(idcs, field):
    callback, _, upsert, userinfo = idcs
    access_token = uuid4().hex
    userinfo.respond(200, json={"sub": "customer", field: "shopper@example.test"})

    response = callback({"email": None}, access_token=access_token)

    assert response.status_code == 302, response.text
    assert response.headers["location"] == "/"
    assert SESSION_COOKIE_NAME in response.cookies
    assert userinfo.call_count == 1
    assert userinfo.calls.last.request.headers["Authorization"] == f"Bearer {access_token}"
    upsert.assert_awaited_once()
    assert upsert.await_args.args[0]["email"] == "shopper@example.test"
    assert upsert.await_args.args[0]["sub"] == "customer"


@pytest.mark.parametrize("field", ["user_email", "preferred_username", "sub"])
def test_callback_prefers_verified_email_like_claims(idcs, field):
    callback, _, upsert, userinfo = idcs

    response = callback({"email": None, field: "shopper@example.test"}, access_token=uuid4().hex)

    assert response.status_code == 302, response.text
    assert SESSION_COOKIE_NAME in response.cookies
    assert not userinfo.called
    upsert.assert_awaited_once()
    assert upsert.await_args.args[0]["email"] == "shopper@example.test"


def test_callback_requires_verified_subject_before_userinfo(idcs):
    callback, _, upsert, userinfo = idcs

    response = callback({"sub": "", "email": None}, access_token=uuid4().hex)

    assert response.status_code == 400
    assert SESSION_COOKIE_NAME not in response.cookies
    assert not userinfo.called
    upsert.assert_not_awaited()


@pytest.mark.parametrize("userinfo_sub", [None, "different-customer"])
def test_callback_rejects_unbound_userinfo(idcs, userinfo_sub):
    callback, _, upsert, userinfo = idcs
    userinfo.respond(200, json={"sub": userinfo_sub, "email": "shopper@example.test"})

    response = callback({"email": None}, access_token=uuid4().hex)

    assert response.status_code == 400
    assert SESSION_COOKIE_NAME not in response.cookies
    upsert.assert_not_awaited()


@pytest.mark.parametrize("upstream_status", [302, 401, 503])
def test_callback_handles_userinfo_http_errors(idcs, upstream_status):
    callback, _, upsert, userinfo = idcs
    userinfo.respond(upstream_status, json={"sub": "customer", "email": "shopper@example.test"})

    response = callback({"email": None}, access_token=uuid4().hex)

    assert response.status_code == 502
    assert SESSION_COOKIE_NAME not in response.cookies
    upsert.assert_not_awaited()


def test_callback_rejects_login_when_jwt_verification_is_disabled(idcs, monkeypatch):
    callback, _, upsert, userinfo = idcs
    monkeypatch.setattr(sso.cfg, "idcs_verify_jwt", False)

    response = callback(access_token=uuid4().hex)

    assert response.status_code == 503
    assert SESSION_COOKIE_NAME not in response.cookies
    assert not userinfo.called
    upsert.assert_not_awaited()


@pytest.mark.parametrize("access_token", [None, "synthetic-access-token"])
@pytest.mark.parametrize("inactive", [False, "0"])
def test_callback_reuses_non_email_subject_and_denies_disabled_user(idcs, monkeypatch, access_token, inactive):
    from contextlib import asynccontextmanager
    from sqlalchemy import create_engine, text
    from sqlalchemy.dialects import sqlite
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool
    from server.database import Base
    from tests.test_postgres_boolean_queries import DialectCheckedSession

    callback, _, _, userinfo = idcs
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session:
            yield DialectCheckedSession(session, sqlite.dialect())
            session.commit()

    monkeypatch.setattr(sso, "get_db", get_db)
    monkeypatch.setattr(sso, "_upsert_sso_user", _real_upsert)
    userinfo.respond(200, json={"sub": "service-user-1", "preferred_username": "service-user-1"})
    claims = {"sub": "service-user-1", "email": None, "preferred_username": "service-user-1"}
    for _ in range(2):
        response = callback(claims, access_token=access_token)
        assert response.status_code == 302, response.text
        assert SESSION_COOKIE_NAME in response.cookies
    with engine.begin() as conn:
        assert conn.execute(text("SELECT count(*) FROM users")).scalar_one() == 1
        conn.execute(text("UPDATE users SET is_active = :inactive"), {"inactive": inactive})
    response = callback(claims, access_token=access_token)
    assert response.status_code == 403
    assert SESSION_COOKIE_NAME not in response.cookies
    engine.dispose()


@pytest.fixture
def sso_users_db(monkeypatch):
    from contextlib import asynccontextmanager
    from sqlalchemy import create_engine
    from sqlalchemy.dialects import sqlite
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool
    from server.database import User
    from tests.test_postgres_boolean_queries import DialectCheckedSession

    engine = create_engine("sqlite://", poolclass=StaticPool)
    User.__table__.create(engine)

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session:
            yield DialectCheckedSession(session, sqlite.dialect())
            session.commit()

    monkeypatch.setattr(sso, "get_db", get_db)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("binding", ["both", "legacy-marker", "subject-username"])
async def test_sso_email_fallback_denies_a_different_bound_subject(sso_users_db, binding):
    from sqlalchemy import text

    email = "bound@example.test"
    owner = await sso._upsert_sso_user({"sub": "bound-subject", "email": email})
    with sso_users_db.begin() as conn:
        if binding == "legacy-marker":
            conn.execute(text("UPDATE users SET username = 'legacy-user' WHERE id = :id"), {"id": owner["id"]})
        elif binding == "subject-username":
            conn.execute(text("UPDATE users SET password_hash = 'fixture-hash' WHERE id = :id"), {"id": owner["id"]})

    with pytest.raises(HTTPException) as denied:
        await sso._upsert_sso_user({"sub": "other-subject", "email": email})

    assert denied.value.status_code == 403
    assert email not in denied.value.detail
    assert "bound-subject" not in denied.value.detail
    with sso_users_db.connect() as conn:
        assert conn.execute(text("SELECT id, last_login FROM users")).all() == [(owner["id"], None)]


@pytest.mark.asyncio
async def test_sso_subject_match_wins_over_another_rows_email(sso_users_db):
    email = "bound@example.test"
    other = await sso._upsert_sso_user({"sub": "other-subject", "email": email})
    owner = await sso._upsert_sso_user({"sub": "bound-subject", "email": "synthetic@idcs.local"})

    result = await sso._upsert_sso_user({"sub": "bound-subject", "email": email})

    assert result["id"] == owner["id"]
    assert result["id"] != other["id"]


@pytest.mark.asyncio
async def test_sso_email_fallback_reuses_an_unbound_local_account(sso_users_db):
    from sqlalchemy import text

    with sso_users_db.begin() as conn:
        conn.execute(text(
            "INSERT INTO users (username, email, password_hash, role, is_active) "
            "VALUES ('local-user', 'Local@example.test', 'fixture-hash', 'user', 1)"
        ))
        user_id = conn.execute(text("SELECT id FROM users")).scalar_one()

    result = await sso._upsert_sso_user({"sub": "new-subject", "email": "local@example.test"})

    assert result["id"] == user_id
    assert result["username"] == "local-user"
    assert "password_hash" not in result
    with sso_users_db.connect() as conn:
        assert conn.execute(text("SELECT password_hash FROM users")).scalar_one() == "fixture-hash"


@pytest.mark.asyncio
async def test_sso_email_fallback_denies_ambiguous_case_variants(sso_users_db):
    from sqlalchemy import text

    with sso_users_db.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (username, email, password_hash, role, is_active) "
                "VALUES (:username, :email, 'fixture-hash', 'user', 1)"
            ),
            [
                {"username": "first", "email": "Local@example.test"},
                {"username": "second", "email": "local@example.test"},
            ],
        )

    with pytest.raises(HTTPException) as denied:
        await sso._upsert_sso_user({"sub": "new-subject", "email": "local@example.test"})

    assert denied.value.status_code == 403


def test_callback_login_logs_omit_raw_email_and_subject(idcs, monkeypatch):
    callback, _, upsert, _ = idcs
    email = "private-user@example.test"
    subject = "private-subject"
    upsert.return_value.update(username=email, email=email)
    log = Mock()
    monkeypatch.setattr(sso, "push_log", log)

    response = callback({"email": email, "sub": subject})

    assert response.status_code == 302
    assert SESSION_COOKIE_NAME in response.cookies
    assert any("SSO login" in call.args[1] for call in log.call_args_list)
    assert email not in repr(log.call_args_list)
    assert subject not in repr(log.call_args_list)


@pytest.fixture
def sso_cookie_client(app_factory, monkeypatch):
    async def verify_id_token(_):
        return {"sub": "provider-subject", "email": "customer@example.test", "name": "Customer"}

    monkeypatch.setenv("AUTH_TOKEN_SECRET", uuid4().hex)
    monkeypatch.setattr(sso, "_verify_id_token", verify_id_token)
    monkeypatch.setattr(sso, "_verify_google_ticket", AsyncMock(return_value={
        "sub": "provider-subject", "email": "customer@example.test", "name": "Customer",
    }))
    monkeypatch.setattr(sso, "_redeem_google_ticket", AsyncMock(return_value=True))
    monkeypatch.setattr(sso, "_upsert_sso_user", AsyncMock(
        return_value={"id": 1, "username": "local-user", "role": "user"},
    ))
    monkeypatch.setattr(sso, "push_log", Mock())

    def create_client(base_url, public_url, environment, cookie_setting, forwarded_proto, *, peer_host="127.0.0.1"):
        with monkeypatch.context() as env:
            env.setenv("ENVIRONMENT", environment)
            env.setenv("SHOP_PUBLIC_URL", public_url)
            env.setenv("DNS_DOMAIN", "")
            env.setenv("IDCS_DOMAIN_URL", DOMAIN)
            env.setenv("IDCS_CLIENT_ID", "test-client")
            env.setenv("IDCS_CLIENT_SECRET", uuid4().hex)
            env.setenv("IDCS_REDIRECT_URI", f"{public_url}/api/auth/sso/callback")
            if cookie_setting is None:
                env.delenv("SESSION_COOKIE_SECURE", raising=False)
            else:
                env.setenv("SESSION_COOKIE_SECURE", cookie_setting)
            settings = importlib.reload(config).Config()
        importlib.reload(config)
        monkeypatch.setattr(sso, "cfg", settings)
        headers = {"x-forwarded-proto": forwarded_proto} if forwarded_proto else {}
        return TestClient(app_factory(sso.router), base_url=base_url, headers=headers, client=(peer_host, 50000))

    return create_client


def _response_cookies(response):
    cookies = SimpleCookie()
    for header in response.headers.get_list("set-cookie"):
        cookies.load(header)
    return cookies


@pytest.mark.parametrize("route", ["login", "idcs", "google", "logout"])
@pytest.mark.parametrize("forwarded_proto,cookie_setting", [("", None), ("https", "false")])
def test_sso_production_cookies_are_secure_behind_tls_termination(
    sso_cookie_client, route, forwarded_proto, cookie_setting,
):
    with sso_cookie_client(
        "http://shop.example.test", "https://shop.example.test", "production",
        cookie_setting, forwarded_proto,
    ) as client:
        if route == "login":
            response = client.get("/api/auth/sso/login", follow_redirects=False)
            expected = {sso._PKCE_COOKIE: False}
        elif route == "idcs":
            login = client.get("/api/auth/sso/login", follow_redirects=False)
            state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
            pkce = _response_cookies(login)[sso._PKCE_COOKIE]
            with respx.mock() as provider:
                provider.post(f"{DOMAIN}/oauth2/v1/token").respond(200, json={"id_token": "fixture"})
                response = client.get(
                    "/api/auth/sso/callback",
                    params={"code": "fixture-code", "state": state},
                    headers={"cookie": f"{pkce.key}={pkce.coded_value}"},
                    follow_redirects=False,
                )
            expected = {SESSION_COOKIE_NAME: False, sso._PKCE_COOKIE: True}
        elif route == "google":
            nonce = sso._sign_cookie(f"fixture-nonce:{int(time.time())}")
            response = client.post(
                "/api/auth/sso/callback", data={"google_ticket": "fixture"},
                headers={"cookie": f"{sso._GOOGLE_HANDOFF_COOKIE}={nonce}"}, follow_redirects=False,
            )
            expected = {SESSION_COOKIE_NAME: False, sso._PKCE_COOKIE: True, sso._GOOGLE_HANDOFF_COOKIE: True}
        else:
            response = client.get("/api/auth/sso/logout", follow_redirects=False)
            expected = {SESSION_COOKIE_NAME: True, sso._PKCE_COOKIE: True}

    assert response.status_code == (303 if route == "google" else 302)
    cookies = _response_cookies(response)
    assert set(cookies) == set(expected)
    for name, expired in expected.items():
        cookie = cookies[name]
        assert cookie["secure"], name
        assert cookie["httponly"], name
        assert cookie["samesite"].lower() == ("none" if name == sso._GOOGLE_HANDOFF_COOKIE else "lax")
        assert (cookie["max-age"] == "0") == expired


@pytest.mark.parametrize(
    "base_url,public_url,cookie_setting,forwarded_proto,secure",
    [
        pytest.param("http://localhost", "http://localhost", None, "", True, id="default"),
        pytest.param("http://localhost", "http://localhost", "false", "", False, id="explicit-http-opt-out"),
        pytest.param("http://localhost", "http://localhost", "typo", "", True, id="invalid-setting"),
        pytest.param("https://localhost", "http://localhost", "false", "", True, id="https-request"),
        pytest.param("http://localhost", "https://shop.example.test", "false", "", True, id="https-public-url"),
        pytest.param("http://localhost", "http://localhost", "false", "https", True, id="https-forwarding"),
    ],
)
def test_sso_pkce_cookie_dev_opt_out_is_limited_to_local_http(
    sso_cookie_client, base_url, public_url, cookie_setting, forwarded_proto, secure,
):
    with sso_cookie_client(base_url, public_url, "development", cookie_setting, forwarded_proto) as client:
        response = client.get("/api/auth/sso/login", follow_redirects=False)

    assert response.status_code == 302
    cookie = _response_cookies(response)[sso._PKCE_COOKIE]
    assert bool(cookie["secure"]) is secure
    assert cookie["httponly"]
    assert cookie["samesite"].lower() == "lax"


@pytest.mark.parametrize(
    "peer_host,headers,secure",
    [
        pytest.param("203.0.113.10", {}, True, id="remote-peer-with-localhost-host"),
        pytest.param("203.0.113.10", {"X-Forwarded-For": "203.0.113.10"}, True, id="remote-peer-with-forwarding"),
        pytest.param("127.0.0.1", {"X-Forwarded-For": "127.0.0.1"}, True, id="forwarded-for"),
        pytest.param("127.0.0.1", {"X-Forwarded-Host": ""}, True, id="forwarded-host-present"),
        pytest.param("127.0.0.1", {"X-Forwarded-Proto": "http"}, True, id="forwarded-proto"),
        pytest.param("127.0.0.1", {"Forwarded": "for=127.0.0.1;proto=http"}, True, id="forwarded"),
        pytest.param("testclient", {}, True, id="non-ip-peer"),
        pytest.param("127.0.0.2", {}, False, id="direct-ipv4-loopback"),
        pytest.param("::1", {}, False, id="direct-ipv6-loopback"),
        pytest.param("127.0.0.1", {"Host": "shop.example.test"}, False, id="loopback-ignores-host"),
    ],
)
def test_sso_pkce_cookie_dev_opt_out_checks_peer_and_forwarding(sso_cookie_client, peer_host, headers, secure):
    with sso_cookie_client(
        "http://localhost", "http://localhost", "development", "false", "", peer_host=peer_host,
    ) as client:
        response = client.get("/api/auth/sso/login", headers=headers, follow_redirects=False)

    assert response.status_code == 302
    cookie = _response_cookies(response)[sso._PKCE_COOKIE]
    assert bool(cookie["secure"]) is secure
    assert cookie["httponly"]
    assert cookie["samesite"].lower() == "lax"


@pytest.fixture
def google_callback(app_factory, monkeypatch):
    verify_ticket = AsyncMock()
    upsert = AsyncMock(return_value={"id": 1, "username": "local-user", "role": "user"})
    issue_token = Mock(return_value="synthetic-session")
    monkeypatch.setattr(sso, "_verify_google_ticket", verify_ticket)
    monkeypatch.setattr(sso, "_redeem_google_ticket", AsyncMock(return_value=True))
    monkeypatch.setenv("AUTH_TOKEN_SECRET", uuid4().hex)
    monkeypatch.setattr(sso, "_upsert_sso_user", upsert)
    monkeypatch.setattr(sso, "issue_token", issue_token)
    with TestClient(app_factory(sso.router), base_url="https://shop.example.test", raise_server_exceptions=False) as client:
        def callback(payload):
            verify_ticket.return_value = payload
            state = sso._sign_cookie(f"fixture-nonce:{int(time.time())}")
            client.cookies.set(sso._GOOGLE_HANDOFF_COOKIE, state)
            return client.post(
                "/api/auth/sso/callback",
                data={"google_ticket": "test-provider-ticket"},
                follow_redirects=False,
            )

        yield callback, upsert, issue_token


@pytest.mark.parametrize("field,limit", [("email", 200), ("sub", 296), ("name", 200)])
@pytest.mark.parametrize(
    "case,value",
    [
        ("missing", None),
        ("null", None),
        ("boolean", False),
        ("number", 7),
        ("list", ["text"]),
        ("dictionary", {"value": "text"}),
        ("blank", "  "),
        ("oversized", None),
        ("oversized-multibyte", None),
        ("unpaired-surrogate", "\ud800"),
    ],
    ids=["missing", "null", "boolean", "number", "list", "dictionary", "blank", "oversized",
         "oversized-multibyte", "unpaired-surrogate"],
)
def test_google_callback_rejects_malformed_ticket_fields(google_callback, field, limit, case, value):
    callback, upsert, issue_token = google_callback
    payload = {"email": "customer@example.test", "sub": "provider-subject", "name": "Customer"}
    if case == "missing":
        payload.pop(field)
    elif case == "oversized":
        payload[field] = "x" * (limit + 1)
    elif case == "oversized-multibyte":
        payload[field] = "é" * (limit // 2 + 1)
    else:
        payload[field] = value

    response = callback(payload)

    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid Google sign-in ticket"}
    assert SESSION_COOKIE_NAME not in response.cookies
    upsert.assert_not_awaited()
    issue_token.assert_not_called()


def test_google_callback_accepts_well_formed_ticket(google_callback):
    callback, upsert, issue_token = google_callback
    email = "a" * 187 + "@example.test"
    subject = "s" * 296
    name = "é" * 100

    response = callback({"email": email.upper(), "sub": subject, "name": name})

    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert response.cookies[SESSION_COOKIE_NAME] == "synthetic-session"
    upsert.assert_awaited_once_with({
        "sub": subject, "email": email, "name": name, "user_email": email, "full_name": name,
    })
    issue_token.assert_called_once_with(user_id=1, username="local-user", role="user", auth_method="google_sso")


def test_google_callback_rejects_an_empty_verified_payload(google_callback):
    callback, upsert, issue_token = google_callback

    response = callback({})

    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid Google sign-in ticket"}
    assert SESSION_COOKIE_NAME not in response.cookies
    upsert.assert_not_awaited()
    issue_token.assert_not_called()


@pytest.mark.asyncio
async def test_distinct_subjects_with_same_display_create_distinct_users(monkeypatch):
    from contextlib import asynccontextmanager
    from sqlalchemy import create_engine
    from sqlalchemy.dialects import sqlite
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool
    from server.database import Base
    from tests.test_postgres_boolean_queries import DialectCheckedSession

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session:
            yield DialectCheckedSession(session, sqlite.dialect())
            session.commit()

    monkeypatch.setattr(sso, "get_db", get_db)
    first = await sso._upsert_sso_user({"sub": "subject-1", "email": "first@example.test", "name": "Same Name"})
    second = await sso._upsert_sso_user({"sub": "subject-2", "email": "second@example.test", "name": "Same Name"})
    assert first["id"] != second["id"]
    assert first["username"] != second["username"]
    engine.dispose()


@pytest.mark.asyncio
async def test_subject_only_user_can_sign_in_after_email_becomes_available(monkeypatch):
    from contextlib import asynccontextmanager
    from sqlalchemy import create_engine, text
    from sqlalchemy.dialects import sqlite
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool
    from server.database import Base
    from tests.test_postgres_boolean_queries import DialectCheckedSession

    engine = create_engine("sqlite://", poolclass=StaticPool)
    Base.metadata.create_all(engine)

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session:
            yield DialectCheckedSession(session, sqlite.dialect())
            session.commit()

    monkeypatch.setattr(sso, "get_db", get_db)
    first = await sso._upsert_sso_user({"sub": "subject-1", "email": "synthetic@idcs.local"})
    second = await sso._upsert_sso_user({"sub": "subject-1", "email": "person@example.test"})
    assert second["id"] == first["id"]
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM users")).scalar_one() == 1
    engine.dispose()
