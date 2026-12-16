"""Regression tests for Bearer-header vs octo_session cookie fallback on orders and checkout."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient
from starlette.requests import Request

from server import auth_security, main
from server.modules import auth as auth_module
from server.modules import orders as orders_module
from server.modules import shop as shop_module

ROOT = Path(__file__).resolve().parents[1]


def _make_request(
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    path: str = "/api/orders",
) -> Request:
    raw_headers: list[tuple[bytes, bytes]] = [
        (key.lower().encode("latin-1"), value.encode("latin-1"))
        for key, value in (headers or {}).items()
    ]
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw_headers.append((b"cookie", cookie_str.encode("latin-1")))
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": raw_headers,
    }
    return Request(scope)


class _Mappings:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def first(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def all(self) -> list[dict[str, Any]]:
        return self._rows


class _Rows:
    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        self._rows = rows or []

    def mappings(self) -> _Mappings:
        return _Mappings(self._rows)


class _DummySpan:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False

    def set_attribute(self, _name: str, _value: Any) -> None:
        return None

    def add_event(self, _name: str, _attrs: dict[str, Any] | None = None) -> None:
        return None


class _DummyTracer:
    def start_as_current_span(self, _name: str) -> _DummySpan:
        return _DummySpan()


@pytest.fixture(autouse=True)
def _signing_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth_security.cfg, "environment", "test")
    monkeypatch.setattr(auth_security.cfg, "auth_token_secret", "test-signing-secret-for-orders")


def test_require_authenticated_user_falls_back_to_session_cookie_when_bearer_is_external_or_expired() -> None:
    valid_cookie = auth_security.issue_token(
        user_id=7,
        username="sso.buyer",
        role="user",
        auth_method="sso",
    )
    expired_token = auth_security.issue_token(
        user_id=7,
        username="sso.buyer",
        role="user",
        ttl_seconds=-60,
    )
    external_rs256_like = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImlkY3MifQ.eyJzdWIiOiJ1c2VyIn0.signature"

    for bad_bearer in (expired_token, external_rs256_like, "not-even-a-token"):
        req = _make_request(
            headers={"Authorization": f"Bearer {bad_bearer}"},
            cookies={auth_security.SESSION_COOKIE_NAME: valid_cookie},
        )
        payload = auth_security.require_authenticated_user(req)
        assert payload["sub"] == 7
        assert payload["username"] == "sso.buyer"
        assert payload["auth_method"] == "sso"


def test_get_bearer_token_prefers_valid_candidate_and_preserves_missing_rejection() -> None:
    valid_bearer = auth_security.issue_token(user_id=1, username="bearer", role="user")
    valid_cookie = auth_security.issue_token(user_id=2, username="cookie", role="user", auth_method="sso")

    assert auth_security.get_bearer_token(
        _make_request(headers={"Authorization": f"Bearer {valid_bearer}"})
    ) == valid_bearer
    assert auth_security.get_bearer_token(
        _make_request(
            headers={"Authorization": "Bearer expired-or-external"},
            cookies={auth_security.SESSION_COOKIE_NAME: valid_cookie},
        )
    ) == valid_cookie
    assert auth_security.get_bearer_token(
        _make_request(headers={"Authorization": "Bearer invalid-only"})
    ) == "invalid-only"

    with pytest.raises(HTTPException) as exc:
        auth_security.get_bearer_token(_make_request(headers={"Authorization": "Bearer   "}))
    assert exc.value.status_code == 401
    assert exc.value.detail == "Authentication required"


def test_require_authenticated_user_rejects_when_both_bearer_and_cookie_are_invalid() -> None:
    req = _make_request(
        headers={"Authorization": "Bearer invalid.header.token"},
        cookies={auth_security.SESSION_COOKIE_NAME: "invalid.cookie.token"},
    )
    with pytest.raises(HTTPException) as exc:
        auth_security.require_authenticated_user(req)
    assert exc.value.status_code == 401
    assert exc.value.detail == "Invalid or expired token"


def test_require_authenticated_user_rejects_missing_tokens_with_authentication_required() -> None:
    for headers in ({}, {"Authorization": ""}, {"Authorization": "Bearer   "}, {"Authorization": "Basic abc"}):
        req = _make_request(headers=headers)
        with pytest.raises(HTTPException) as exc:
            auth_security.require_authenticated_user(req)
        assert exc.value.status_code == 401
        assert exc.value.detail == "Authentication required"


def test_mixed_valid_bearer_does_not_escalate_to_cookie_privileges_while_invalid_bearer_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth_security.cfg, "internal_service_key", "")
    valid_password_user = auth_security.issue_token(
        user_id=10,
        username="password-user",
        role="user",
        auth_method="password",
    )
    valid_sso_admin = auth_security.issue_token(
        user_id=11,
        username="sso-admin",
        role="admin",
        auth_method="sso",
    )

    mixed_valid_req = _make_request(
        headers={"Authorization": f"Bearer {valid_password_user}"},
        cookies={auth_security.SESSION_COOKIE_NAME: valid_sso_admin},
    )
    for fn in (
        auth_security.require_sso_user,
        lambda r: auth_security.require_role(r, "admin"),
        auth_security.require_admin_or_internal_service,
    ):
        with pytest.raises(HTTPException) as exc:
            fn(mixed_valid_req)
        assert exc.value.status_code == 403

    fallback_req = _make_request(
        headers={"Authorization": "Bearer external-idcs-jwt"},
        cookies={auth_security.SESSION_COOKIE_NAME: valid_sso_admin},
    )
    assert auth_security.require_sso_user(fallback_req)["sub"] == 11
    assert auth_security.require_role(fallback_req, "admin")["sub"] == 11
    assert auth_security.require_admin_or_internal_service(fallback_req)["sub"] == 11


@pytest.mark.asyncio
async def test_orders_and_profile_succeed_with_stale_bearer_and_valid_sso_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid_cookie = auth_security.issue_token(
        user_id=42,
        username="sso.shopper",
        role="user",
        auth_method="sso",
    )
    stale_bearer = auth_security.issue_token(
        user_id=42,
        username="sso.shopper",
        role="user",
        ttl_seconds=-10,
    )

    class _FakeDb:
        async def execute(self, statement: Any, params: dict[str, Any] | None = None) -> _Rows:
            sql = str(statement)
            if "FROM users WHERE id" in sql:
                return _Rows(
                    [
                        {
                            "id": 42,
                            "username": "sso.shopper",
                            "email": "sso.shopper@example.test",
                            "role": "user",
                            "last_login": None,
                        }
                    ]
                )
            if "FROM orders o LEFT JOIN customers c" in sql and "WHERE o.id = :id" in sql:
                return _Rows(
                    [
                        {
                            "id": 101,
                            "customer_id": 5,
                            "user_id": 42,
                            "customer_name": "sso.shopper",
                            "customer_email": "sso.shopper@example.test",
                            "total": 199.0,
                            "status": "processing",
                            "payment_method": "credit_card",
                            "payment_status": "paid",
                            "payment_required": 0,
                            "payment_provider": "simulated",
                            "payment_provider_reference": "pi_101",
                            "payment_gateway_request_id": "pgw-101",
                            "payment_paid_at": None,
                            "shipping_address": "100 Drone Way",
                            "notes": "",
                            "created_at": "2026-12-16T00:00:00",
                        }
                    ]
                )
            if "FROM orders o LEFT JOIN customers c" in sql:
                return _Rows(
                    [
                        {
                            "id": 101,
                            "customer_id": 5,
                            "user_id": 42,
                            "customer_name": "sso.shopper",
                            "customer_email": "sso.shopper@example.test",
                            "total": 199.0,
                            "status": "processing",
                            "payment_method": "credit_card",
                            "payment_status": "paid",
                            "payment_required": 0,
                            "payment_provider": "simulated",
                            "payment_provider_reference": "pi_101",
                            "payment_gateway_request_id": "pgw-101",
                            "payment_paid_at": None,
                            "shipping_address": "100 Drone Way",
                            "created_at": "2026-12-16T00:00:00",
                            "subtotal": 199.0,
                            "shipping_cost": 0.0,
                        }
                    ]
                )
            return _Rows([])

    @asynccontextmanager
    async def _db():
        yield _FakeDb()

    async def _fake_sync_customers(**_kwargs: Any) -> dict[str, Any]:
        return {"synced": False, "reason": "test"}

    async def _fake_sync_order(**_kwargs: Any) -> dict[str, Any]:
        return {"synced": False, "reason": "test"}

    async def _fake_resolve_direct_items(_db: Any, _items: Any) -> list[dict[str, Any]]:
        return [{"product_id": 1, "quantity": 1, "price": 199.0}]

    async def _fake_ensure_customer(_db: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"id": 5, "email": "sso.shopper@example.test", "name": "sso.shopper"}

    async def _fake_place_order(_db: Any, **kwargs: Any) -> dict[str, Any]:
        assert kwargs["user_id"] == 42
        return {
            "order": {"id": 101},
            "tracking_number": "OCTO-101",
            "total": 199.0,
            "subtotal": 199.0,
            "coupon": {"discount": 0.0},
            "shipping_cost": 0.0,
            "item_count": 1,
            "idempotent_replay": False,
        }

    monkeypatch.setattr(auth_module, "get_db", _db)
    monkeypatch.setattr(auth_module, "get_tracer", lambda: _DummyTracer())
    monkeypatch.setattr(orders_module, "get_db", _db)
    monkeypatch.setattr(orders_module, "get_tracer", lambda: _DummyTracer())
    monkeypatch.setattr(orders_module, "push_log", lambda *a, **k: None)
    monkeypatch.setattr(orders_module, "sync_customers_from_crm", _fake_sync_customers)
    monkeypatch.setattr(orders_module, "sync_order_to_crm", _fake_sync_order)
    monkeypatch.setattr(orders_module, "resolve_direct_items", _fake_resolve_direct_items)
    monkeypatch.setattr(orders_module, "ensure_customer", _fake_ensure_customer)
    monkeypatch.setattr(orders_module, "place_order", _fake_place_order)

    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="https://shop.test") as client:
        headers = {"Authorization": f"Bearer {stale_bearer}"}

        no_cookie_list = await client.get("/api/orders", headers=headers)
        assert no_cookie_list.status_code == 401
        assert no_cookie_list.json()["detail"] == "Invalid or expired token"

        no_cookie_get = await client.get("/api/orders/101", headers=headers)
        assert no_cookie_get.status_code == 401
        assert no_cookie_get.json()["detail"] == "Invalid or expired token"

        client.cookies.set(auth_security.SESSION_COOKIE_NAME, valid_cookie)

        profile_res = await client.get("/api/auth/profile", headers=headers)
        assert profile_res.status_code == 200, profile_res.text
        assert profile_res.json()["username"] == "sso.shopper"

        order_res = await client.post(
            "/api/orders",
            headers=headers,
            json={"items": [{"product_id": 1, "quantity": 1}]},
        )
        assert order_res.status_code == 200, order_res.text
        assert order_res.json()["order_id"] == 101

        list_res = await client.get("/api/orders", headers=headers)
        assert list_res.status_code == 200, list_res.text
        assert list_res.json()["orders"][0]["id"] == 101

        detail_res = await client.get("/api/orders/101", headers=headers)
        assert detail_res.status_code == 200, detail_res.text
        assert detail_res.json()["id"] == 101


@pytest.mark.asyncio
async def test_shop_checkout_links_sso_cookie_user_despite_external_bearer_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid_cookie = auth_security.issue_token(
        user_id=77,
        username="edge.buyer",
        role="user",
        auth_method="sso",
    )
    external_idcs_bearer = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImlkY3MifQ.eyJzdWIiOiJlZGdlIn0.sig"

    class _FakeDb:
        async def execute(self, statement: Any, params: dict[str, Any] | None = None) -> _Rows:
            sql = str(statement)
            if "FROM users WHERE id" in sql:
                return _Rows(
                    [
                        {
                            "id": 77,
                            "username": "edge.buyer",
                            "email": "edge.buyer@example.test",
                            "role": "user",
                        }
                    ]
                )
            return _Rows([])

    @asynccontextmanager
    async def _db():
        yield _FakeDb()

    async def _fake_sync_customers(**_kwargs: Any) -> dict[str, Any]:
        return {"synced": False, "reason": "test"}

    async def _fake_sync_order(**_kwargs: Any) -> dict[str, Any]:
        return {"synced": False, "reason": "test"}

    async def _fake_fetch_cart(_db: Any, _sid: str) -> list[dict[str, Any]]:
        return [{"product_id": 1, "quantity": 1, "price": 250.0}]

    async def _fake_ensure_customer(_db: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"id": 9, "email": "edge.buyer@example.test", "name": "edge.buyer"}

    async def _fake_place_order(_db: Any, **kwargs: Any) -> dict[str, Any]:
        assert kwargs["user_id"] == 77
        return {
            "order": {"id": 202, "status": "payment_pending", "payment_status": "pending", "payment_required": 1},
            "tracking_number": "OCTO-202",
            "total": 250.0,
            "subtotal": 250.0,
            "coupon": {"discount": 0.0},
            "shipping_cost": 0.0,
            "item_count": 1,
            "idempotent_replay": False,
        }

    async def _fake_authorize(**_kwargs: Any) -> dict[str, Any]:
        return {"status": "authorized", "provider": "simulated", "method": "credit_card", "payment_gateway": {}}

    async def _fake_update_payment(_db: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"order_status": "paid", "payment_status": "paid", "payment_required": 0, "payment_gateway_request_id": ""}

    monkeypatch.setattr(shop_module, "get_db", _db)
    monkeypatch.setattr(shop_module, "get_tracer", lambda: _DummyTracer())
    monkeypatch.setattr(shop_module, "push_log", lambda *a, **k: None)
    monkeypatch.setattr(shop_module, "sync_customers_from_crm", _fake_sync_customers)
    monkeypatch.setattr(shop_module, "sync_order_to_crm", _fake_sync_order)
    monkeypatch.setattr(shop_module, "fetch_cart_items", _fake_fetch_cart)
    monkeypatch.setattr(shop_module, "ensure_customer", _fake_ensure_customer)
    monkeypatch.setattr(shop_module, "place_order", _fake_place_order)
    monkeypatch.setattr(shop_module, "authorize_simulated_payment", _fake_authorize)
    monkeypatch.setattr(shop_module, "update_order_payment_state", _fake_update_payment)

    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="https://shop.test") as client:
        client.cookies.set(auth_security.SESSION_COOKIE_NAME, valid_cookie)
        res = await client.post(
            "/api/shop/checkout",
            headers={"Authorization": f"Bearer {external_idcs_bearer}"},
            json={
                "session_id": "test-session",
                "checkout_idempotency_key": "550e8400-e29b-41d4-a716-446655440099",
            },
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["order_id"] == 202
        assert body["authenticated_user"]["username"] == "edge.buyer"


@pytest.mark.asyncio
async def test_shop_checkout_allows_guest_with_empty_bearer_and_rejects_invalid_or_inactive_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_users: list[dict[str, Any]] = []

    class _FakeDb:
        async def execute(self, statement: Any, params: dict[str, Any] | None = None) -> _Rows:
            sql = str(statement)
            if "FROM users WHERE id" in sql:
                return _Rows(db_users)
            return _Rows([])

    @asynccontextmanager
    async def _db():
        yield _FakeDb()

    async def _fake_sync_customers(**_kwargs: Any) -> dict[str, Any]:
        return {"synced": False, "reason": "test"}

    async def _fake_sync_order(**_kwargs: Any) -> dict[str, Any]:
        return {"synced": False, "reason": "test"}

    async def _fake_fetch_cart(_db: Any, _sid: str) -> list[dict[str, Any]]:
        return [{"product_id": 1, "quantity": 1, "price": 100.0}]

    async def _fake_ensure_customer(_db: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"id": 1, "email": "buyer@octo.local", "name": "OCTO Buyer"}

    async def _fake_place_order(_db: Any, **kwargs: Any) -> dict[str, Any]:
        assert kwargs["user_id"] is None
        return {
            "order": {"id": 303, "status": "payment_pending", "payment_status": "pending", "payment_required": 1},
            "tracking_number": "OCTO-303",
            "total": 100.0,
            "subtotal": 100.0,
            "coupon": {"discount": 0.0},
            "shipping_cost": 0.0,
            "item_count": 1,
            "idempotent_replay": False,
        }

    async def _fake_authorize(**_kwargs: Any) -> dict[str, Any]:
        return {"status": "authorized", "provider": "simulated", "method": "credit_card", "payment_gateway": {}}

    async def _fake_update_payment(_db: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"order_status": "paid", "payment_status": "paid", "payment_required": 0, "payment_gateway_request_id": ""}

    monkeypatch.setattr(shop_module, "get_db", _db)
    monkeypatch.setattr(shop_module, "get_tracer", lambda: _DummyTracer())
    monkeypatch.setattr(shop_module, "push_log", lambda *a, **k: None)
    monkeypatch.setattr(shop_module, "sync_customers_from_crm", _fake_sync_customers)
    monkeypatch.setattr(shop_module, "sync_order_to_crm", _fake_sync_order)
    monkeypatch.setattr(shop_module, "fetch_cart_items", _fake_fetch_cart)
    monkeypatch.setattr(shop_module, "ensure_customer", _fake_ensure_customer)
    monkeypatch.setattr(shop_module, "place_order", _fake_place_order)
    monkeypatch.setattr(shop_module, "authorize_simulated_payment", _fake_authorize)
    monkeypatch.setattr(shop_module, "update_order_payment_state", _fake_update_payment)

    inactive_user_token = auth_security.issue_token(user_id=999, username="deactivated", role="user")

    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="https://shop.test") as client:
        guest_res = await client.post(
            "/api/shop/checkout",
            headers={"Authorization": "Bearer   "},
            json={
                "session_id": "guest-session",
                "checkout_idempotency_key": "550e8400-e29b-41d4-a716-446655440100",
            },
        )
        assert guest_res.status_code == 200, guest_res.text
        assert guest_res.json()["authenticated_user"] is None

        bad_checkout_res = await client.post(
            "/api/shop/checkout",
            headers={"Authorization": "Bearer invalid-token"},
            json={
                "session_id": "bad-token-session",
                "checkout_idempotency_key": "550e8400-e29b-41d4-a716-446655440101",
            },
        )
        assert bad_checkout_res.status_code == 401
        assert bad_checkout_res.json()["detail"] == "Invalid or expired token"

        inactive_checkout_res = await client.post(
            "/api/shop/checkout",
            headers={"Authorization": f"Bearer {inactive_user_token}"},
            json={
                "session_id": "inactive-user-session",
                "checkout_idempotency_key": "550e8400-e29b-41d4-a716-446655440102",
            },
        )
        assert inactive_checkout_res.status_code == 401
        assert inactive_checkout_res.json()["detail"] == "Authenticated checkout user was not found"

        bad_order_res = await client.post(
            "/api/orders",
            headers={"Authorization": "Bearer invalid-token"},
            json={"items": [{"product_id": 1, "quantity": 1}]},
        )
        assert bad_order_res.status_code == 401
        assert bad_order_res.json()["detail"] == "Invalid or expired token"


def test_shop_and_page_templates_preserve_session_and_logout_contracts() -> None:
    shop_html = (ROOT / "server/templates/shop.html").read_text(encoding="utf-8")
    page_html = (ROOT / "server/templates/page.html").read_text(encoding="utf-8")

    assert "/api/auth/profile" in shop_html
    assert "/api/auth/sso/logout" in shop_html
    assert "probeCookieSession" in shop_html
    assert "allowGuestRetry" in shop_html
    assert "authGeneration" in shop_html

    assert "/api/auth/profile" in page_html
    assert "/api/auth/sso/logout" in page_html
    assert "withAuthRetry" in page_html
    assert "authFetch" in page_html


@pytest.mark.skipif(shutil.which("node") is None, reason="node runtime not installed")
def test_shop_and_page_js_auth_retry_and_downgrade_guard_behavior() -> None:
    shop_html = (ROOT / "server/templates/shop.html").read_text(encoding="utf-8")
    page_html = (ROOT / "server/templates/page.html").read_text(encoding="utf-8")

    shop_script = re.findall(r"<script[^>]*>(.*?)</script>", shop_html, re.S)[0]
    page_script = re.findall(r"<script[^>]*>(.*?)</script>", page_html, re.S)[0]
    page_script = re.sub(r'"\{\{.*?\}\}"', '"orders"', page_script)
    page_script = re.sub(r"\{\{.*?\}\}", "true", page_script)

    # Extract function blocks up to `/* ── Categories` from shop.html and up to `function renderSignals` from page.html
    shop_auth_js = shop_script.split("/* ── Categories", 1)[0]
    page_auth_js = page_script.split("function renderSignals(", 1)[0]

    harness = f"""
const assert = require('assert');
const vm = require('vm');

function makeStorage(initial = {{}}) {{
  const data = new Map(Object.entries(initial));
  return {{
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => data.set(k, String(v)),
    removeItem: (k) => data.delete(k),
  }};
}}

function makeEl() {{
  return {{
    textContent: '',
    value: '',
    hidden: false,
    elements: {{
      customer_name: {{ value: '' }},
      customer_email: {{ value: '' }},
      company: {{ value: '' }},
    }},
  }};
}}

async function runShopTests() {{
  // 1. Expired localStorage token with NO cookie session must NOT silently downgrade POST /api/shop/checkout to guest
  const calls1 = [];
  const elements1 = {{
    buyerAuthChip: makeEl(),
    buyerIdentityText: makeEl(),
    buyerSignOutBtn: makeEl(),
    checkoutForm: makeEl(),
    checkoutStatus: makeEl(),
  }};
  const mockFetch1 = async (url, opts) => {{
      calls1.push({{ url, opts }});
      if (url === '/api/auth/profile') return {{ ok: false, status: 401, json: async () => ({{ detail: 'Invalid or expired token' }}) }};
      if (url === '/api/shop/checkout') return {{ ok: false, status: 401, json: async () => ({{ detail: 'Invalid or expired token' }}) }};
      return {{ ok: true, status: 200, json: async () => ({{}}) }};
  }};
  const ctx1 = {{
    window: {{ __nativeFetch: mockFetch1, fetch: mockFetch1 }},
    localStorage: makeStorage({{
      'octo-auth-token': 'expired-token',
      'octo-auth-user': JSON.stringify({{ username: 'stale', email: 'stale@example.test' }}),
    }}),
    document: {{ getElementById: (id) => elements1[id] || makeEl() }},
    crypto: {{ randomUUID: () => 'uuid-1', getRandomValues: (a) => a }},
  }};
  vm.runInNewContext(
    {json.dumps(shop_auth_js)} + '; this.__apiFetch = apiFetch; this.__state = state; this.__signOutBuyer = signOutBuyer; this.__syncBuyerSession = syncBuyerSession;',
    ctx1
  );
  const res1 = await ctx1.__apiFetch('/api/shop/checkout', {{ method: 'POST', headers: {{ Authorization: 'Bearer expired-token' }} }});
  assert.strictEqual(res1.status, 401, 'checkout must return 401 instead of silent guest downgrade');
  assert.strictEqual(ctx1.localStorage.getItem('octo-auth-token'), null);
  assert.strictEqual(ctx1.localStorage.getItem('octo-auth-user'), null);
  assert.strictEqual(elements1.buyerAuthChip.textContent, 'Guest');
  assert.strictEqual(calls1.filter((c) => c.url === '/api/shop/checkout').length, 1);

  // 2. Expired localStorage token WITH active cookie session retries checkout cleanly with cookie
  const calls2 = [];
  const elements2 = {{
    buyerAuthChip: makeEl(),
    buyerIdentityText: makeEl(),
    buyerSignOutBtn: makeEl(),
    checkoutForm: makeEl(),
    checkoutStatus: makeEl(),
  }};
  const mockFetch2 = async (url, opts) => {{
      calls2.push({{ url, opts }});
      if (url === '/api/auth/profile') return {{ ok: true, status: 200, json: async () => ({{ id: 7, username: 'sso.user', email: 'sso@example.test' }}) }};
      if (url === '/api/shop/checkout') {{
        if (opts.headers.Authorization) return {{ ok: false, status: 401, json: async () => ({{ detail: 'Invalid or expired token' }}) }};
        return {{ ok: true, status: 200, json: async () => ({{ order_id: 99 }}) }};
      }}
      return {{ ok: true, status: 200, json: async () => ({{}}) }};
  }};
  const ctx2 = {{
    window: {{ __nativeFetch: mockFetch2, fetch: mockFetch2 }},
    localStorage: makeStorage({{ 'octo-auth-token': 'expired-token' }}),
    document: {{ getElementById: (id) => elements2[id] || makeEl() }},
    crypto: {{ randomUUID: () => 'uuid-2', getRandomValues: (a) => a }},
  }};
  vm.runInNewContext(
    {json.dumps(shop_auth_js)} + '; this.__apiFetch = apiFetch; this.__state = state; this.__signOutBuyer = signOutBuyer; this.__syncBuyerSession = syncBuyerSession;',
    ctx2
  );
  const res2 = await ctx2.__apiFetch('/api/shop/checkout', {{ method: 'POST', headers: {{ Authorization: 'Bearer expired-token' }} }});
  assert.strictEqual(res2.status, 200);
  assert.strictEqual(calls2.filter((c) => c.url === '/api/shop/checkout').length, 2);
  assert.strictEqual(calls2[1].opts.credentials, 'same-origin');
  assert.strictEqual(calls2[1].opts.headers.Authorization, undefined);
  assert.strictEqual(elements2.buyerAuthChip.textContent, 'Signed in');

  // 3. In-flight syncBuyerSession cannot re-authenticate after signOutBuyer
  let resolveProfile;
  const elements3 = {{
    buyerAuthChip: makeEl(),
    buyerIdentityText: makeEl(),
    buyerSignOutBtn: makeEl(),
    checkoutForm: makeEl(),
    checkoutStatus: makeEl(),
  }};
  const mockFetch3 = async (url) => {{
      if (url === '/api/auth/profile') {{
        return await new Promise((r) => {{ resolveProfile = r; }});
      }}
      return {{ ok: true, status: 200, json: async () => ({{}}) }};
  }};
  const ctx3 = {{
    window: {{ __nativeFetch: mockFetch3, fetch: mockFetch3 }},
    localStorage: makeStorage({{}}),
    document: {{ getElementById: (id) => elements3[id] || makeEl() }},
    crypto: {{ randomUUID: () => 'uuid-3', getRandomValues: (a) => a }},
  }};
  vm.runInNewContext(
    {json.dumps(shop_auth_js)} + '; this.__syncBuyerSession = syncBuyerSession; this.__signOutBuyer = signOutBuyer; this.__state = state;',
    ctx3
  );
  const syncPromise = ctx3.__syncBuyerSession();
  await ctx3.__signOutBuyer();
  resolveProfile({{ ok: true, status: 200, json: async () => ({{ id: 8, username: 'late.user', email: 'late@example.test' }}) }});
  await syncPromise;
  assert.strictEqual(ctx3.__state.sessionAuthenticated, false);
  assert.strictEqual(ctx3.__state.authUser, null);
}}

async function runPageTests() {{
  const calls = [];
  const ctx = {{
    localStorage: makeStorage({{ 'octo-auth-token': 'stale-token' }}),
    fetch: async (url, opts) => {{
      calls.push({{ url, opts }});
      if (opts.headers.Authorization) return {{ ok: false, status: 401 }};
      return {{ ok: true, status: 200, json: async () => ({{ orders: [{{ id: 1 }}] }}) }};
    }},
  }};
  vm.runInNewContext(
    {json.dumps(page_auth_js)} + '; this.__fetchJson = fetchJson;',
    ctx
  );
  const data = await ctx.__fetchJson('/api/orders', true);
  assert.strictEqual(data.orders.length, 1);
  assert.strictEqual(calls.length, 2);
  assert.strictEqual(calls[0].opts.credentials, 'same-origin');
  assert.strictEqual(calls[1].opts.credentials, 'same-origin');
  assert.strictEqual(calls[1].opts.headers.Authorization, undefined);
  assert.strictEqual(ctx.localStorage.getItem('octo-auth-token'), null);
}}

Promise.all([runShopTests(), runPageTests()]).catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"JS behavioral harness failed:\n{proc.stderr}\n{proc.stdout}"
