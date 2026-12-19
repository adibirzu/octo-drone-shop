import re
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import Request

from server.modules import admin, observability_dashboard, orders, services

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _request(host="shop.example.test", **headers):
    headers = {"host": host, **headers}
    return Request({
        "type": "http",
        "scheme": "https",
        "path": "/api/auth/sso/login",
        "headers": [(name.encode(), value.encode()) for name, value in headers.items()],
    })


@pytest.fixture
def sso_domains(monkeypatch):
    monkeypatch.setenv("DNS_DOMAIN", "example.test")
    monkeypatch.setenv("DNS_SECONDARY_DOMAIN", "secondary.test")
    monkeypatch.delenv("ALLOWED_SSO_DOMAINS", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_URL", raising=False)


def test_sso_callback_uses_listed_shop_origins(sso_domains):
    from server.modules.sso import _resolve_redirect_uri

    path = "/api/auth/sso/callback"
    fallback = "https://shop.example.test" + path
    assert _resolve_redirect_uri(_request("shop.secondary.test"), fallback) == "https://shop.secondary.test" + path
    assert _resolve_redirect_uri(_request("other.secondary.test"), fallback) == fallback


def test_google_broker_uses_configured_domain(sso_domains):
    from server.modules.sso import _resolve_cp_broker_url

    assert _resolve_cp_broker_url(_request("shop.secondary.test")) == "https://cp.secondary.test"
    assert _resolve_cp_broker_url(_request("shop.outside.test")) == "https://cp.example.test"


def test_vm_nginx_rejects_unlisted_hosts_and_forwards_canonical_host():
    path = Path(__file__).resolve().parents[1] / "deploy/vm/nginx/nginx.conf"
    config = path.read_text()
    for port in (80, 443):
        assert re.search(rf"listen {port} [^;]*default_server;[^}}]*return 444;", config, re.S)
    assert "$host" not in config and "$http_host" not in config
    for app in ("shop", "crm"):
        origin = rf"{app}\.\$\{{DNS_DOMAIN\}}"
        assert re.search(rf"return 301 https://{origin}\$request_uri;", config)
        assert re.search(rf"proxy_set_header\s+Host\s+{origin};", config)
        assert re.search(rf"proxy_set_header\s+X-Forwarded-Host\s+{origin};", config)


@pytest.mark.asyncio
async def test_admin_lookup_rejects_unlisted_identifier_before_query():
    db = AsyncMock()
    db.execute.return_value = MagicMock()
    db.execute.return_value.mappings.return_value.first.return_value = None
    with pytest.raises(ValueError):
        await admin._require_existing_row(db, "audit_logs", 1)
    db.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_order_and_event_limits_use_bound_values(monkeypatch):
    db = AsyncMock()
    db.execute.return_value = MagicMock()

    @asynccontextmanager
    async def session():
        yield db

    monkeypatch.setattr(orders, "get_db", session)
    monkeypatch.setattr(orders, "require_authenticated_or_internal_service", lambda _: {"sub": "1", "role": "user"})
    monkeypatch.setattr(observability_dashboard, "AsyncSessionLocal", session)

    await orders.list_orders(_request(), limit=17)
    await observability_dashboard._payment_gateway_events(
        order_id=0, trace_id="", gateway_request_id="", limit=19,
    )
    for execution, value in zip(db.execute.await_args_list, [17, 19], strict=True):
        statement, params = execution.args
        assert value in params.values()
        assert str(value) not in str(statement)


@pytest.mark.asyncio
async def test_ticket_lookup_uses_expanding_bound_ids(monkeypatch):
    tickets = MagicMock()
    tickets.mappings.return_value.all.return_value = [{"id": 13}, {"id": 14}]
    db = AsyncMock()
    db.execute.side_effect = [tickets, MagicMock()]

    @asynccontextmanager
    async def session():
        yield db

    monkeypatch.setattr(services, "get_db", session)
    assert await services.get_tickets(1) == {"tickets": [{"id": 13, "messages": []}, {"id": 14, "messages": []}]}
    statement, params = db.execute.await_args.args
    assert params == {"ticket_ids": [13, 14]}
    assert statement._bindparams["ticket_ids"].expanding
