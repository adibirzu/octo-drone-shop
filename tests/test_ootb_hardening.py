"""Offline contracts for safe out-of-box deployment."""

from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import Mock

import pytest
from httpx import ASGITransport, AsyncClient

from server import main

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("path", ["/health", "/api/health"])
async def test_liveness_remains_available_when_database_is_unavailable(path, monkeypatch):
    monkeypatch.setattr(main, "get_db", Mock(side_effect=RuntimeError("synthetic-secret")))
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.get(path)
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert "synthetic-secret" not in response.text


async def test_readiness_redacts_database_errors_from_response_and_span(monkeypatch):
    span = Mock()
    tracer = Mock()
    tracer.start_as_current_span.return_value.__enter__ = Mock(return_value=span)
    tracer.start_as_current_span.return_value.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(main, "get_tracer", lambda: tracer)

    @asynccontextmanager
    async def unavailable():
        raise RuntimeError("synthetic-secret")
        yield

    monkeypatch.setattr(main, "get_db", unavailable)
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.get("/ready")
    assert response.status_code == 503
    assert "synthetic-secret" not in response.text
    assert "synthetic-secret" not in repr(span.mock_calls)


async def test_readiness_handles_unconfigured_optional_integrations(monkeypatch):
    db = Mock()
    from unittest.mock import AsyncMock
    db.execute = AsyncMock()

    @asynccontextmanager
    async def available():
        yield db

    monkeypatch.setattr(main, "get_db", available)
    for key in ("oci_genai_endpoint", "oci_genai_model_id", "oci_compartment_id", "langfuse_host", "langfuse_public_key", "langfuse_secret_key"):
        monkeypatch.setattr(main.cfg, key, "", raising=False)
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.get("/ready")
    assert response.status_code == 200
    assert response.json()["genai_configured"] is False
    assert response.json()["langfuse_configured"] is False


@pytest.mark.parametrize("path", ["Dockerfile", "services/async-worker/Dockerfile", "services/workflow-gateway/Dockerfile"])
def test_container_permissions_and_nonroot(path):
    dockerfile = (ROOT / path).read_text()
    runtime = dockerfile.rsplit("\nFROM ", 1)[-1]
    assert "USER 10001" in runtime or "USER appuser" in runtime
    if path != "services/workflow-gateway/Dockerfile":
        assert "chmod -R a+rX" in runtime.split("\nUSER ")[0]
    else:
        assert "chmod -R a+rX /out" in dockerfile
    if "apt-get update" in dockerfile:
        for stage in dockerfile.split("\nFROM "):
            if "apt-get update" in stage:
                assert "https://" in stage.split("apt-get update")[0]


def test_worker_service_endpoints_are_parameterized():
    manifest = (ROOT / "services/async-worker/k8s/deployment.yaml").read_text()
    for variable in ("OCTO_WORKER_REDIS_URL", "OCTO_WORKER_CRM_BASE_URL", "OCTO_WORKER_OTEL_EXPORTER_OTLP_ENDPOINT"):
        assert f'${{{variable}}}' in manifest
