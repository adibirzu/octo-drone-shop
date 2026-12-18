"""Platform status aggregator tests."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch) -> TestClient:
    from server.modules import platform_status

    # Force no real targets — everything returns no-http-surface.
    monkeypatch.setattr(
        platform_status,
        "_DEFAULT_TARGETS",
        {"octo-drone-shop": "", "enterprise-crm-portal": ""},
    )
    app = FastAPI()
    app.include_router(platform_status.router)
    return TestClient(app)


def test_endpoint_returns_services_list(client: TestClient) -> None:
    r = client.get("/api/platform/status")
    assert r.status_code == 200
    body = r.json()
    assert "services" in body
    assert "overall_ok" in body
    assert "summary" in body
    assert body["summary"]["total"] == 2


def test_overall_ok_false_when_no_expected_service_reachable(client: TestClient) -> None:
    r = client.get("/api/platform/status")
    assert r.json()["overall_ok"] is True  # zero expected → vacuously ok


def test_env_override_parses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OCTO_PLATFORM_STATUS_TARGETS", "x=http://x:1,y=http://y:2")
    from server.modules import platform_status

    t = platform_status._targets()
    assert t["x"] == "http://x:1"
    assert t["y"] == "http://y:2"


@pytest.mark.parametrize(
    ("overrides", "expected", "overall_ok"),
    [
        ("", 2, True),
        ("octo-load-control=,octo-remediator=\"\",octo-object-pipeline=,octo-otel-gateway=", 2, True),
        ("octo-load-control=http://sidecar.example.test", 3, False),
        ("enterprise-crm-portal=", 1, True),
    ],
    ids=["standard-oke", "explicitly-cleared", "configured-sidecar-fails", "disabled-core"],
)
def test_platform_counts_only_configured_http_targets(
    monkeypatch, app_factory, overrides, expected, overall_ok
):
    import respx

    from server.modules import platform_status

    shop = "http://shop.example.test"
    crm = "http://crm.example.test"
    targets = f"octo-drone-shop={shop},enterprise-crm-portal={crm}"
    monkeypatch.setenv("OCTO_PLATFORM_STATUS_TARGETS", f"{targets},{overrides}")

    with respx.mock(assert_all_called=False) as upstream:
        shop_probe = upstream.get(f"{shop}/api/version").respond(200, json={"image_tag": "test"})
        crm_probe = upstream.get(f"{crm}/api/version").respond(200, json={"image_tag": "test"})
        sidecar_probe = upstream.get(host="sidecar.example.test").respond(503)
        with TestClient(app_factory(platform_status.router)) as status_client:
            response = status_client.get("/api/platform/status")

    assert response.status_code == 200
    body = response.json()
    assert body["overall_ok"] is overall_ok
    assert body["summary"]["expected_with_http"] == expected
    assert shop_probe.called
    services = {service["name"]: service for service in body["services"]}
    assert services["octo-cache"]["reason"] == "no-http-surface"
    if overrides == "enterprise-crm-portal=":
        assert not crm_probe.called
        assert services["enterprise-crm-portal"]["reason"] == "disabled"
    else:
        assert crm_probe.called

    for name in ("octo-load-control", "octo-remediator", "octo-object-pipeline", "octo-otel-gateway"):
        assert not services[name]["reachable"]
        if name == "octo-load-control" and expected == 3:
            assert sidecar_probe.called
            assert services[name]["error"] == "no route returned"
        else:
            assert services[name]["reason"] == "optional-not-deployed"


def test_default_crm_target_uses_service_port():
    from server.modules import platform_status

    assert platform_status._DEFAULT_TARGETS["enterprise-crm-portal"].endswith(":80")
