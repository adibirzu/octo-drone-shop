"""IDCS / OCI IAM Identity Domain SSO — OIDC Authorization Code + PKCE.

Why a fresh implementation rather than a copy of the CRM portal
================================================================
``enterprise-crm-portal`` ships an "intentionally vulnerable" SSO module that
decodes the IDCS ID token without verifying the JWT signature
(``_decode_jwt_claims``). The drone shop is meant to be a clean reference app,
so this module always verifies ID tokens via the IDCS JWKS endpoint
(``/admin/v1/SigningCert/jwk``) using PyJWT + the ``cryptography`` backend.

Flow
----
1. ``GET  /api/auth/sso/login``     – build the IDCS authorize URL with PKCE
                                       (S256), stash ``state`` + ``code_verifier``
                                       in a short-lived signed cookie that is
                                       independent of the user-facing session.
2. ``GET  /api/auth/sso/callback``  – verify cookie → exchange code for tokens
                                       → verify ID token signature, ``aud``,
                                       ``iss``, ``exp``, ``nbf`` → upsert local
                                       user → issue our existing HMAC bearer
                                       token → redirect to ``/`` with the token
                                       in an httpOnly cookie so the SPA can
                                       call protected APIs.
3. ``GET  /api/auth/sso/status``    – returns ``{configured, provider, ...}``
                                       so the login page knows whether to show
                                       the SSO button.
4. ``GET  /api/auth/sso/logout``    – clears the local token cookie and
                                       optionally redirects to the IDCS logout
                                       endpoint when one is configured.

Cross-tenancy portability
-------------------------
Every IDCS-related value comes from environment variables (``IDCS_*``). No
tenancy OCID, region, or domain hostname is hardcoded. Adopt the app in a new
tenancy by setting four secrets — see ``docs/install-guide.md``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from ipaddress import IPv4Network, ip_address
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx
import jwt
from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import bindparam, delete, insert, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from server.active_flags import ActiveFlag
from server.auth_security import SESSION_COOKIE_NAME, _secret_bytes, issue_token
from server.config import cfg
from server.database import GoogleHandoffRedemption, get_db
from server.observability.logging_sdk import push_log
from server.observability.otel_setup import get_tracer
from server.observability.security_spans import security_span

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth/sso", tags=["sso"])

_PKCE_COOKIE = "octo_sso_pkce"
_GOOGLE_HANDOFF_COOKIE = "__Host-octo_shop_google_nonce"
_GOOGLE_HANDOFF_COOKIE_OPTIONS = {"secure": True, "httponly": True, "samesite": "none", "path": "/"}
_GOOGLE_HANDOFF_NONCE = re.compile(r"[A-Za-z0-9_-]{43}")
_GOOGLE_HANDOFF_CALLBACK = "/api/auth/sso/callback"
_GOOGLE_HANDOFF_TTL_SECONDS = 120
_GOOGLE_JWKS_TTL_SECONDS = 60
_HTTPS_ORIGIN = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?")
_PKCE_TTL_SECONDS = 600  # 10 minutes — IDCS authorize → callback round-trip
_JWKS_CACHE: dict[str, tuple[float, dict]] = {}
_JWKS_TTL_SECONDS = 3600
_ISSUER_CACHE: dict[str, tuple[float, frozenset[str]]] = {}
_ISSUER_TTL_SECONDS = 3600
_OCI_IDCS_ISSUER = "https://identity.oraclecloud.com/"
_LOOPBACK_IPV4 = IPv4Network("127.0.0.0/8")
_LOOPBACK_IPV6 = ip_address("::1")
_FORWARDING_HEADERS = ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded")


# ── PKCE helpers ───────────────────────────────────────────────────────


def _is_direct_loopback(request: Request) -> bool:
    if request.client is None or any(header in request.headers for header in _FORWARDING_HEADERS):
        return False
    try:
        peer = ip_address(request.client.host)
    except ValueError:
        return False
    return peer in _LOOPBACK_IPV4 or peer == _LOOPBACK_IPV6


def _sso_cookie_options(request: Request) -> dict[str, Any]:
    allow_local_http = (
        not cfg.session_cookie_secure
        and cfg.environment.strip().lower() == "development"
        and request.url.scheme == "http"
        and _is_direct_loopback(request)
        and not cfg.shop_public_url.lower().startswith("https://")
    )
    return {"secure": not allow_local_http, "httponly": True, "samesite": "lax"}


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def _sign_cookie(value: str) -> str:
    """HMAC-sign the PKCE cookie payload using the same secret as bearer tokens.

    We reuse :func:`server.auth_security._secret_bytes` so the cookie has the
    same security properties as our session token (rotates with the app
    secret, fails fast if the secret is missing in production).
    """
    sig = hmac.new(_secret_bytes(), value.encode("utf-8"), hashlib.sha256).digest()
    return f"{value}.{_b64url(sig)}"


def _verify_cookie(signed: str) -> str | None:
    if not signed or "." not in signed:
        return None
    value, sig_part = signed.rsplit(".", 1)
    expected = _b64url(
        hmac.new(_secret_bytes(), value.encode("utf-8"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_part, expected):
        return None
    return value


# ── JWKS verification ──────────────────────────────────────────────────


def _issuer_aliases(issuer: str) -> set[str]:
    """Allow only the default HTTPS port and final slash to vary."""
    if not issuer.startswith("https://") or any(
        char in "?#\\" or ord(char) <= 32 or ord(char) == 127 for char in issuer
    ):
        return set()

    try:
        url = urlsplit(issuer)
        port = url.port
    except ValueError:
        return set()
    if not url.hostname or url.username is not None or url.netloc.endswith(":"):
        return set()

    authority = url.netloc.removesuffix(":443")
    ports = ("", ":443") if port is None or authority != url.netloc else ("",)
    path = url.path.removesuffix("/")
    return {
        f"https://{authority}{port_suffix}{path}{slash}"
        for port_suffix in ports
        for slash in ("", "/")
    }


async def _idcs_issuers() -> frozenset[str]:
    if cfg.idcs_issuer:
        return frozenset({cfg.idcs_issuer})

    domain_url = cfg.idcs_domain_url
    cached = _ISSUER_CACHE.get(domain_url)
    if cached and time.monotonic() - cached[0] < _ISSUER_TTL_SECONDS:
        return cached[1]

    issuers = _issuer_aliases(domain_url) | {domain_url}
    domain = urlsplit(domain_url)
    if domain.scheme == "https" and (domain.hostname or "").endswith(".identity.oraclecloud.com"):
        issuers |= _issuer_aliases(_OCI_IDCS_ISSUER)

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(f"{domain_url}/.well-known/openid-configuration")
        response.raise_for_status()
        metadata = response.json()
        discovered = metadata.get("issuer") if isinstance(metadata, dict) else None
        aliases = _issuer_aliases(discovered) if isinstance(discovered, str) else set()
        if aliases:
            resolved = frozenset(issuers | aliases)
            _ISSUER_CACHE[domain_url] = (time.monotonic(), resolved)
            return resolved
    except (httpx.HTTPError, ValueError):
        pass

    logger.warning("IDCS discovery issuer unavailable. Using configured domain and applicable OCI issuer.")
    return frozenset(issuers)


async def _fetch_jwks(force: bool = False) -> dict:
    """Fetch and cache the IDCS JWKS document.

    IDCS exposes its signing keys at ``{domain}/admin/v1/SigningCert/jwk``.
    The cache TTL is 1h; we re-fetch on key-id mismatch or when ``force`` is
    set so signing key rotations are picked up automatically.
    """
    cached = _JWKS_CACHE.get(cfg.idcs_domain_url)
    if not force and cached and (time.time() - cached[0] < _JWKS_TTL_SECONDS):
        return cached[1]

    jwks_url = f"{cfg.idcs_domain_url}/admin/v1/SigningCert/jwk"
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(jwks_url)
    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"IDCS JWKS unreachable ({resp.status_code})",
        )
    document = resp.json()
    _JWKS_CACHE[cfg.idcs_domain_url] = (time.time(), document)
    return document


def _select_key(jwks: dict, kid: str | None) -> dict | None:
    keys = jwks.get("keys") or []
    if kid:
        for key in keys:
            if key.get("kid") == kid:
                return key
    return keys[0] if keys else None


async def _verify_id_token(id_token: str) -> dict[str, Any]:
    """Verify an IDCS-issued ID token via JWKS.

    Validates the RS256 signature, trusted issuer, client audience, issued-at
    time, expiry, and optional not-before claim. Refetches JWKS once on key-id
    mismatch to handle key rotation transparently.
    """
    if not cfg.idcs_verify_jwt:
        raise HTTPException(status_code=503, detail="ID token verification is required")

    try:
        unverified = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed ID token: {exc}") from exc

    kid = unverified.get("kid")
    jwks = await _fetch_jwks()
    key = _select_key(jwks, kid)
    if key is None:
        # Possible signing-key rotation; refetch and retry once.
        jwks = await _fetch_jwks(force=True)
        key = _select_key(jwks, kid)
    if key is None:
        raise HTTPException(status_code=502, detail="No matching JWKS key for ID token")

    try:
        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(key)
        return jwt.decode(
            id_token,
            key=public_key,
            algorithms=["RS256"],
            audience=cfg.idcs_client_id,
            issuer=await _idcs_issuers(),
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"ID token verification failed: {exc}") from exc


# ── User upsert ────────────────────────────────────────────────────────


def _email_claim(claims: dict[str, Any], fields: tuple[str, ...]) -> str:
    for field in fields:
        value = claims.get(field)
        if isinstance(value, str) and "@" in value:
            return value.strip()
    return ""


async def _userinfo_email(access_token: str, subject: str) -> str:
    if urlsplit(cfg.idcs_domain_url).scheme != "https":
        raise HTTPException(status_code=503, detail="IDCS UserInfo requires HTTPS")
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            response = await client.get(
                f"{cfg.idcs_domain_url}/oauth2/v1/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
        response.raise_for_status()
        claims = response.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(status_code=502, detail="IDCS UserInfo unavailable") from None

    if not isinstance(claims, dict) or claims.get("sub") != subject:
        raise HTTPException(status_code=400, detail="IDCS UserInfo subject mismatch")
    return _email_claim(claims, ("email", "user_email", "preferred_username", "name"))


async def _upsert_sso_user(claims: dict[str, Any]) -> dict[str, Any]:
    """Find or create a local user for the IDCS subject.

    SSO-provisioned users get a non-usable password hash (``"sso:<sub>"``) so
    they can never authenticate via the password endpoint.
    """
    email = (claims.get("email") or "").strip().lower()
    sub = (claims.get("sub") or "").strip()
    if not email or not sub:
        raise HTTPException(status_code=400, detail="ID token missing email/sub")

    subject_digest = hashlib.sha256(sub.encode("utf-8")).hexdigest()
    username = f"sso-{subject_digest}"
    subject_marker = f"sso:{sub}"
    role = "user"  # Role assignment is intentionally NOT taken from the token claims

    async with get_db() as db:
        by_subject = text(
            "SELECT id, username, email, role, is_active, password_hash "
            "FROM users WHERE username = :username"
        )
        existing = await db.execute(by_subject, {"username": username})
        row = existing.mappings().first()
        if row is None:
            email_matches = await db.execute(
                text(
                    "SELECT id, username, email, role, is_active, password_hash "
                    "FROM users WHERE lower(email) = :email"
                ),
                {"email": email},
            )
            matches = email_matches.mappings().fetchmany(2)
            if len(matches) > 1:
                raise HTTPException(status_code=403, detail="SSO sign-in denied")
            if matches:
                row = matches[0]
                if re.fullmatch(r"sso-[0-9a-f]{64}", row["username"]):
                    raise HTTPException(status_code=403, detail="SSO sign-in denied")

        if row:
            password_hash = row["password_hash"]
            if password_hash.startswith("sso:") and password_hash != subject_marker:
                raise HTTPException(status_code=403, detail="SSO sign-in denied")
            if row["is_active"] in (False, 0, "0", None):
                raise HTTPException(status_code=403, detail="User is inactive")
            await db.execute(
                text("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = :id"),
                {"id": row["id"]},
            )
            user = dict(row)
            del user["password_hash"]
            return user

        try:
            await db.execute(
                text(
                    "INSERT INTO users (username, email, password_hash, role, is_active) "
                    "VALUES (:u, :e, :p, :r, :active_flag)"
                ).bindparams(bindparam("active_flag", value=True, type_=ActiveFlag("users"))),
                {"u": username, "e": email, "p": subject_marker, "r": role},
            )
        except IntegrityError:
            raise HTTPException(status_code=403, detail="SSO sign-in denied") from None
        created = await db.execute(by_subject, {"username": username})
        user = dict(created.mappings().one())
        del user["password_hash"]
        return user


# ── Routes ─────────────────────────────────────────────────────────────


def _sso_request_origin(request: Request) -> tuple[str, str] | None:
    """Match the request authority against configured Shop HTTPS origins."""
    authority = (
        request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    ).split(",")[0].strip().lower().removesuffix(":443")
    domains = (
        os.getenv("DNS_DOMAIN", ""),
        os.getenv("DNS_SECONDARY_DOMAIN", ""),
        *os.getenv("ALLOWED_SSO_DOMAINS", "").split(","),
    )
    for configured in domains:
        domain = configured.strip().lower()
        if domain and authority in (domain, f"shop.{domain}"):
            return authority, domain
    return None


def _resolve_redirect_uri(request: Request, fallback_uri: str) -> str:
    matched = _sso_request_origin(request)
    if matched is None:
        return fallback_uri
    host, _ = matched
    return urlunsplit(("https", host, "/api/auth/sso/callback", "", ""))


def _shop_google_handoff_urls() -> tuple[str, str] | None:
    issuer = os.getenv("SHOP_GOOGLE_HANDOFF_ISSUER", "").strip().rstrip("/")
    callback = os.getenv("SHOP_GOOGLE_HANDOFF_REDIRECT_URI", "").strip()
    callback_origin = callback.removesuffix(_GOOGLE_HANDOFF_CALLBACK)
    if (
        callback_origin == callback or not _HTTPS_ORIGIN.fullmatch(issuer)
        or not _HTTPS_ORIGIN.fullmatch(callback_origin)
    ):
        return None
    try:
        # Validate canonical HTTPS authorities and reject out-of-range ports.
        if urlsplit(issuer).port == 0 or urlsplit(callback).port == 0:
            return None
    except ValueError:
        return None
    return issuer, callback


async def _verify_google_ticket(ticket: str, browser_nonce: str) -> dict | None:
    configured = _shop_google_handoff_urls()
    if not configured or not ticket or len(ticket) > 4096 or not _GOOGLE_HANDOFF_NONCE.fullmatch(browser_nonce):
        return None
    issuer, _ = configured
    jwks_url = f"{issuer}/api/auth/google/shop/jwks"
    try:
        header = jwt.get_unverified_header(ticket)
        kid = header.get("kid")
        if (
            header.get("alg") != "ES256" or header.get("typ") != "shop-google-handoff+jwt"
            or not isinstance(kid, str) or not 1 <= len(kid) <= 128
            or {"crit", "jwk", "jku", "x5u"} & header.keys()
        ):
            return None

        now = time.time()
        cached = _JWKS_CACHE.get(jwks_url)
        if cached and now - cached[0] < _GOOGLE_JWKS_TTL_SECONDS:
            document = cached[1]
        else:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.get(jwks_url)
            response.raise_for_status()
            if len(response.content) > 32768:
                return None
            document = response.json()
            if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
                return None
            _JWKS_CACHE[jwks_url] = (now, document)

        matches = [key for key in document["keys"] if isinstance(key, dict) and key.get("kid") == kid]
        if len(matches) != 1:
            return None
        jwk = matches[0]
        if (
            jwk.get("kty") != "EC" or jwk.get("crv") != "P-256"
            or jwk.get("alg") != "ES256" or jwk.get("use") != "sig" or "d" in jwk
        ):
            return None
        key = jwt.PyJWK.from_dict(jwk, algorithm="ES256").key
        claims = jwt.decode(
            ticket, key, algorithms=["ES256"], issuer=issuer, audience="octodemo:shop",
            options={"require": ["iss", "aud", "iat", "exp", "jti", "nonce", "sub"], "strict_aud": True},
        )
        jti = claims["jti"]
        nonce = claims["nonce"]
        if (
            type(claims["iat"]) is not int or type(claims["exp"]) is not int
            or not 0 < claims["exp"] - claims["iat"] <= _GOOGLE_HANDOFF_TTL_SECONDS
            or not isinstance(jti, str) or not _GOOGLE_HANDOFF_NONCE.fullmatch(jti)
            or not isinstance(nonce, str) or not _GOOGLE_HANDOFF_NONCE.fullmatch(nonce)
            or not secrets.compare_digest(nonce, browser_nonce)
            or claims.get("kind") != "google_login" or claims.get("provider") != "google"
        ):
            return None
        return claims
    except (httpx.HTTPError, jwt.PyJWTError, ValueError, TypeError, OverflowError):
        return None


async def _redeem_google_ticket(ticket: dict) -> bool:
    # A database constraint arbitrates requests across app workers and replicas.
    now = int(time.time())
    if ticket["exp"] <= now:
        return False
    try:
        async with get_db() as db:
            await db.execute(delete(GoogleHandoffRedemption).where(GoogleHandoffRedemption.expires_at <= now))
            await db.execute(insert(GoogleHandoffRedemption).values(
                jti_digest=hashlib.sha256(ticket["jti"].encode("ascii")).hexdigest(),
                nonce_digest=hashlib.sha256(ticket["nonce"].encode("ascii")).hexdigest(),
                expires_at=int(time.time()) + _PKCE_TTL_SECONDS,
            ))
    except IntegrityError:
        return False
    except SQLAlchemyError:
        raise HTTPException(503, "Shop Google sign-in is unavailable") from None
    return True


def _google_ticket_claims(ticket_data: dict[str, Any]) -> dict[str, str] | None:
    claims: dict[str, str] = {}
    # Reserve four bytes for the "sso:" prefix within the password hash column's limit.
    for field, max_bytes in (("email", 200), ("sub", 296), ("name", 200)):
        value = ticket_data.get(field)
        if not isinstance(value, str) or len(value) > max_bytes:
            return None
        normalized = value.strip()
        if field == "email":
            normalized = normalized.lower()
        try:
            raw_size = len(value.encode("utf-8"))
            normalized_size = len(normalized.encode("utf-8"))
        except UnicodeEncodeError:
            return None
        if raw_size > max_bytes or not 0 < normalized_size <= max_bytes:
            return None
        claims[field] = normalized
    return {**claims, "user_email": claims["email"], "full_name": claims["name"]}


@router.get("/status")
async def sso_status() -> dict:
    return {
        "configured": cfg.idcs_configured,
        "provider": "OCI IAM Identity Domain (IDCS)" if cfg.idcs_configured else None,
        "domain_url": cfg.idcs_domain_url if cfg.idcs_configured else None,
        "verify_jwt": cfg.idcs_verify_jwt,
    }


@router.get("/providers")
async def sso_providers(request: Request):
    """Expose available SSO login providers and their endpoints."""
    redirect_uri = _resolve_redirect_uri(request, cfg.idcs_redirect_uri)
    base = redirect_uri.rsplit("/api/auth/sso/callback", 1)[0]
    return {
        "providers": ["idcs", "google"],
        "login_urls": {
            "idcs": f"{base}/api/auth/sso/login?provider=idcs",
            "google": f"{base}/api/auth/sso/login?provider=google",
        },
    }


@router.get("/login")
async def sso_login(
    request: Request,
    idp: str | None = None,
    provider: str | None = None,
):
    tracer = get_tracer()
    with tracer.start_as_current_span("auth.sso.login_initiate") as span:
        idp_val = idp or provider or request.query_params.get("idp") or request.query_params.get("provider")
        if idp_val and idp_val.strip().lower() == "google":
            configured = _shop_google_handoff_urls()
            if not configured:
                raise HTTPException(status_code=503, detail="Google SSO is not configured")
            issuer, redirect_uri = configured
            request_host = request.url.netloc.lower().removesuffix(":443")
            callback_host = urlsplit(redirect_uri).netloc.lower().removesuffix(":443")
            if request_host != callback_host:
                raise HTTPException(status_code=400, detail="Use the configured Shop origin for Google sign-in")
            span.set_attribute("auth.method", "google_broker")
            nonce = secrets.token_urlsafe(32)
            query = urlencode({"return_to": redirect_uri, "shop_nonce": nonce})
            response = RedirectResponse(f"{issuer}/api/auth/google/start?{query}", status_code=303)
            response.headers["Cache-Control"] = "no-store"
            response.set_cookie(
                _GOOGLE_HANDOFF_COOKIE, _sign_cookie(f"{nonce}:{int(time.time())}"),
                max_age=_PKCE_TTL_SECONDS, **_GOOGLE_HANDOFF_COOKIE_OPTIONS,
            )
            return response

        span.set_attribute("auth.method", "idcs_oidc")
        span.set_attribute("auth.idcs.domain", cfg.idcs_domain_url)
        if not cfg.idcs_configured:
            span.set_attribute("auth.sso.error", "not_configured")
            raise HTTPException(status_code=503, detail="SSO is not configured")

    redirect_uri = _resolve_redirect_uri(request, cfg.idcs_redirect_uri)

    state = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = _pkce_challenge(code_verifier)

    params = {
        "response_type": "code",
        "client_id": cfg.idcs_client_id,
        "redirect_uri": redirect_uri,
        "scope": cfg.idcs_scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if idp_val and idp_val.strip().lower() == "google":
        params["idp"] = "Google"

    authorize_url = f"{cfg.idcs_domain_url}/oauth2/v1/authorize?{urlencode(params)}"

    cookie_payload = _sign_cookie(f"{state}:{code_verifier}:{int(time.time())}:{redirect_uri}")
    redirect = RedirectResponse(url=authorize_url, status_code=302)
    redirect.set_cookie(
        _PKCE_COOKIE,
        cookie_payload,
        max_age=_PKCE_TTL_SECONDS,
        path="/",
        **_sso_cookie_options(request),
    )
    push_log("INFO", "SSO login initiated", **{"auth.method": "idcs_sso"})
    return redirect


@router.post("/callback")
async def shop_google_callback(request: Request, google_ticket: str = Form("")):
    failure = RedirectResponse("/login?sso_error=invalid_ticket", status_code=303)
    failure.headers["Cache-Control"] = "no-store"
    cookie = request.cookies.get(_GOOGLE_HANDOFF_COOKIE, "")
    if len(cookie) > 128 or not cookie.isascii():
        return failure
    state = _verify_cookie(cookie)
    if not state:
        return failure
    nonce, _, timestamp = state.partition(":")
    if not timestamp.isascii() or not timestamp.isdecimal() or len(timestamp) > 12:
        return failure
    if not 0 <= time.time() - int(timestamp) <= _PKCE_TTL_SECONDS:
        return failure
    ticket_data = await _verify_google_ticket(google_ticket, nonce)
    if ticket_data is None:
        return failure
    claims = _google_ticket_claims(ticket_data)
    if claims is None:
        raise HTTPException(status_code=400, detail="Invalid Google sign-in ticket")
    if not await _redeem_google_ticket(ticket_data):
        return failure
    user = await _upsert_sso_user(claims)
    bearer = issue_token(
        user_id=int(user["id"]), username=str(user["username"]), role=str(user["role"]), auth_method="google_sso",
    )
    response = RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"})
    cookie_options = _sso_cookie_options(request)
    response.delete_cookie(_GOOGLE_HANDOFF_COOKIE, **_GOOGLE_HANDOFF_COOKIE_OPTIONS)
    response.delete_cookie(_PKCE_COOKIE, path="/", **cookie_options)
    response.set_cookie(SESSION_COOKIE_NAME, bearer, path="/", **cookie_options)
    return response


@router.get("/callback")
async def sso_callback(
    request: Request,
    code: str = "",
    state: str = "",
    error: str = "",
    google_ticket: str = "",
):
    tracer = get_tracer()
    with tracer.start_as_current_span("auth.sso.callback") as span:
        if google_ticket:
            return RedirectResponse("/login?sso_error=invalid_ticket", status_code=302, headers={"Cache-Control": "no-store"})
        if error:
            span.set_attribute("auth.sso.idp_error", error)
            return RedirectResponse(url=f"/login?sso_error={error}", status_code=302)
        if not code or not state:
            return RedirectResponse(url="/login?sso_error=missing_code", status_code=302)

        signed_cookie = request.cookies.get(_PKCE_COOKIE, "")
        cookie_value = _verify_cookie(signed_cookie)
        if not cookie_value or cookie_value.count(":") < 2:
            security_span(
                "csrf",
                severity="high",
                payload="missing_or_tampered_pkce_cookie",
                source_ip=request.client.host if request.client else "unknown",
                endpoint="/api/auth/sso/callback",
            )
            return RedirectResponse(url="/login?sso_error=invalid_state", status_code=302)

        parts = cookie_value.split(":")
        stored_state = parts[0]
        code_verifier = parts[1]
        issued_at_str = parts[2]
        effective_redirect_uri = ":".join(parts[3:]) if len(parts) > 3 else _resolve_redirect_uri(request, cfg.idcs_redirect_uri)
        try:
            issued_at = int(issued_at_str)
        except ValueError:
            return RedirectResponse(url="/login?sso_error=invalid_state", status_code=302)
        if time.time() - issued_at > _PKCE_TTL_SECONDS:
            return RedirectResponse(url="/login?sso_error=expired_state", status_code=302)
        if not hmac.compare_digest(stored_state, state):
            security_span(
                "csrf",
                severity="high",
                payload="state_mismatch",
                source_ip=request.client.host if request.client else "unknown",
                endpoint="/api/auth/sso/callback",
            )
            return RedirectResponse(url="/login?sso_error=invalid_state", status_code=302)

        # Exchange the authorization code for tokens.
        async with httpx.AsyncClient(timeout=15.0) as client:
            token_resp = await client.post(
                f"{cfg.idcs_domain_url}/oauth2/v1/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": effective_redirect_uri,
                    "code_verifier": code_verifier,
                },
                auth=(cfg.idcs_client_id, cfg.idcs_client_secret),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        if token_resp.status_code != 200:
            span.set_attribute("auth.sso.token_status", token_resp.status_code)
            push_log(
                "ERROR",
                "SSO token exchange failed",
                **{
                    "auth.method": "idcs_sso",
                    "auth.sso.token_status": token_resp.status_code,
                },
            )
            return RedirectResponse(url="/login?sso_error=token_exchange_failed", status_code=302)

        tokens = token_resp.json()
        id_token = tokens.get("id_token") or ""
        if not id_token:
            return RedirectResponse(url="/login?sso_error=missing_id_token", status_code=302)

        claims = await _verify_id_token(id_token)
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            raise HTTPException(status_code=400, detail="ID token missing email/sub")

        email = _email_claim(claims, ("email", "user_email", "preferred_username", "sub"))
        access_token = tokens.get("access_token")
        if not email and isinstance(access_token, str) and access_token:
            email = await _userinfo_email(access_token, subject)
        if not email:
            digest = hashlib.sha256(subject.strip().encode("utf-8")).hexdigest()
            email = f"{digest}@idcs.local"

        user = await _upsert_sso_user({**claims, "email": email})
        bearer = issue_token(
            user_id=int(user["id"]),
            username=str(user["username"]),
            role=str(user["role"]),
            auth_method="sso",
        )

        push_log(
            "INFO",
            "SSO login completed",
            **{
                "auth.method": "idcs_sso",
                "auth.role": user["role"],
            },
        )
        span.set_attribute("auth.method", "idcs_sso")

        # Drop the PKCE cookie and set the session cookie.
        cookie_options = _sso_cookie_options(request)
        redirect = RedirectResponse(url="/", status_code=302)
        redirect.delete_cookie(_PKCE_COOKIE, path="/", **cookie_options)
        redirect.set_cookie(
            SESSION_COOKIE_NAME,
            bearer,
            path="/",
            **cookie_options,
        )
        return redirect


@router.get("/logout")
async def sso_logout(request: Request):
    response: JSONResponse | RedirectResponse
    if cfg.idcs_configured and cfg.idcs_post_logout_redirect:
        logout_url = (
            f"{cfg.idcs_domain_url}/oauth2/v1/userlogout"
            f"?post_logout_redirect_uri={cfg.idcs_post_logout_redirect}"
        )
        response = RedirectResponse(url=logout_url, status_code=302)
    else:
        response = JSONResponse({"status": "logged_out"})
    cookie_options = _sso_cookie_options(request)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", **cookie_options)
    response.delete_cookie(_PKCE_COOKIE, path="/", **cookie_options)
    return response
