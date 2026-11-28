"""Offline contracts for readiness, privileged controls, and build identity."""
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from httpx import ASGITransport, AsyncClient

from server import auth_security, main
from server.modules import dashboard, integrations


@pytest.mark.parametrize("fails", [False, True])
async def test_ready_status_and_disclosure(monkeypatch, fails):
    db = Mock()
    db.execute = AsyncMock(side_effect=RuntimeError("synthetic-database-secret") if fails else None)

    @asynccontextmanager
    async def database():
        yield db

    monkeypatch.setattr(main, "get_db", database)
    for key in ("oracle_dsn", "java_apm_service_url", "oci_genai_model_id", "oci_genai_endpoint", "_langfuse_project_name", "langfuse_host"):
        monkeypatch.setattr(main.cfg, key, "synthetic-sensitive-marker")
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.get("/ready")
    assert response.status_code == (503 if fails else 200)
    body = response.json()
    assert body["ready"] is not fails
    assert body["database"] == ("disconnected" if fails else "connected")
    assert body["status"] == ("unavailable" if fails else "ok")
    assert isinstance(body["build"], dict)
    assert isinstance(body["apm_configured"], bool)
    assert "synthetic-sensitive-marker" not in response.text
    assert "synthetic-database-secret" not in response.text


ROUTES = [
    ("POST", "/api/integrations/crm/sync-order"),
    ("POST", "/api/integrations/crm/sync-customers"),
    ("GET", "/api/integrations/crm/customers"),
    ("POST", "/api/dashboard/demo/customer"),
    ("POST", "/api/dashboard/demo/company"),
    ("POST", "/api/dashboard/demo/orders"),
    ("POST", "/api/dashboard/demo/sync-customers"),
]


@pytest.mark.parametrize("method,path", ROUTES)
@pytest.mark.parametrize("role,expected", [(None, 401), ("viewer", 403), ("user", 403), ("admin", 200), ("service", 200)])
async def test_privileged_routes(method, path, role, expected, monkeypatch):
    monkeypatch.setattr(auth_security.cfg, "internal_service_key", "synthetic-key")
    monkeypatch.setattr(auth_security.cfg, "auth_token_secret", "synthetic-signing-key")
    sync = AsyncMock(return_value={"status": "ok", "synced": True})
    listing = AsyncMock(return_value=[])
    for module in (integrations, dashboard):
        monkeypatch.setattr(module, "sync_customers_from_crm", sync)
        monkeypatch.setattr(module, "sync_order_to_crm", sync)
    monkeypatch.setattr(integrations, "list_synced_customers", listing)
    db = Mock()
    db.scalar = AsyncMock(return_value=None)
    db.flush = AsyncMock()
    db.execute = AsyncMock(return_value=Mock(scalars=Mock(return_value=[])))
    @asynccontextmanager
    async def database():
        yield db
    db_access = Mock(side_effect=database)
    monkeypatch.setattr(dashboard, "get_db", db_access)
    headers = {}
    if role == "service":
        headers["X-Internal-Service-Key"] = "synthetic-key"
    elif role:
        token = auth_security.issue_token(user_id=1, username="synthetic", role=role)
        headers["Authorization"] = f"Bearer {token}"
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.request(method, path, headers=headers, **({"json": {}} if method == "POST" else {}))
    assert response.status_code == expected
    if expected != 200:
        sync.assert_not_called()
        listing.assert_not_called()
        db_access.assert_not_called()


@pytest.mark.parametrize("build,tag,expected", [("build-a", None, "build-a"), (None, "tag-a", "tag-a"), ("build-a", "tag-a", "build-a"), (None, None, "unknown")])
@pytest.mark.parametrize("path", ["/health", "/healthz", "/api/health", "/api/version"])
async def test_build_identity(monkeypatch, build, tag, expected, path):
    for key, value in (("BUILD_VERSION", build), ("APP_IMAGE_TAG", tag), ("SOURCE_COMMIT", "source-a"), ("GIT_SHA", "fallback-a")):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        body = (await client.get(path)).json()
    if path == "/api/version":
        assert body["image_tag"] == expected
        assert body["git_sha"] == "source-a"
    else:
        assert body["build"] == {"version": expected, "source_commit": "source-a"}


def test_build_version_is_plumbed():
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "Dockerfile").read_text()
    deploy = (root / "deploy/deploy.sh").read_text()
    assert "ARG BUILD_VERSION" in dockerfile
    assert "BUILD_VERSION=${BUILD_VERSION}" in dockerfile
    assert "--build-arg BUILD_VERSION=${TAG}" in deploy
    assert "--build-arg SOURCE_COMMIT=${SOURCE_COMMIT}" in deploy


@pytest.mark.parametrize("source,fallback,expected", [(None, "fallback-a", "fallback-a"), (None, None, "unknown"), ("source-a", "fallback-a", "source-a")])
async def test_source_commit_precedence(monkeypatch, source, fallback, expected):
    for key, value in (("SOURCE_COMMIT", source), ("GIT_SHA", fallback)):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        for path in ("/health", "/healthz", "/api/health", "/api/version"):
            body = (await client.get(path)).json()
            assert (body["git_sha"] if path == "/api/version" else body["build"]["source_commit"]) == expected
