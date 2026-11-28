from pathlib import Path

import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from server.modules import integrations, orders

ROOT = Path(__file__).resolve().parents[1]


def test_cart_invalid_input_has_error_status():
    app = FastAPI()
    app.include_router(orders.router)
    response = TestClient(app).post("/api/cart/add", json={"product_id": "invalid"})
    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid product id"}


def test_sync_order_rejects_invalid_numbers(monkeypatch):
    monkeypatch.setattr(integrations, "require_admin_or_internal_service", lambda request: None)
    app = FastAPI()
    app.include_router(integrations.router)
    response = TestClient(app).post("/api/integrations/crm/sync-order", json={"order_id": "invalid"})
    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid order payload"}


def test_ticket_failure_does_not_leak_exception(monkeypatch):
    class FailedClient:
        def __init__(self, **kwargs): pass
        async def __aenter__(self): raise RuntimeError("private_marker")
        async def __aexit__(self, *args): pass
    monkeypatch.setattr(integrations, "_crm_url", lambda: "configured")
    monkeypatch.setattr(integrations.httpx, "AsyncClient", FailedClient)
    app = FastAPI()
    app.include_router(integrations.router)
    response = TestClient(app).get("/api/integrations/crm/ticket-products?ticket_id=1")
    assert response.status_code == 502
    assert response.json() == {"detail": "CRM request failed"}


def test_security_workflow_contract():
    workflow = yaml.safe_load((ROOT / ".github/workflows/security-gates.yml").read_text())
    triggers = workflow.get("on", workflow.get(True))
    assert "paths" not in (triggers["pull_request"] or {})
    jobs = workflow["jobs"]
    commands = [step.get("run", "") for step in jobs["python-sast"]["steps"]]
    assert any("pip-audit -r requirements.txt --strict" in c and "|| true" not in c for c in commands)
    node = [step.get("run", "") for step in jobs["node-audit"]["steps"]]
    assert "npm ci" in node
    assert (ROOT / "package.json").exists() and (ROOT / "package-lock.json").exists()


def test_dependabot_covers_manifests():
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
    actual = {(u["package-ecosystem"], u["directory"]) for u in config["updates"]}
    assert {("pip", "/"), ("pip", "/services/async-worker"), ("pip", "/services/cache/client"), ("npm", "/"), ("gomod", "/services/workflow-gateway"), ("github-actions", "/"), ("docker", "/"), ("docker", "/services/async-worker"), ("docker", "/services/workflow-gateway")} <= actual
    assert all(u["schedule"]["interval"] == "weekly" for u in config["updates"])


def test_env_example_build_identity_and_hygiene():
    content = (ROOT / ".env.example").read_text()
    assert "SOURCE_COMMIT=" in content and "BUILD_VERSION=" in content
    assert "identity.oraclecloud.com" not in content



def test_env_example_documents_static_config_keys():
    import ast
    source = ast.parse((ROOT / "server/config.py").read_text())
    keys = set()
    for node in ast.walk(source):
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            name = node.args[0].value
            if isinstance(name, str) and name.isupper() and (isinstance(node.func, ast.Attribute) and node.func.attr == "getenv" or isinstance(node.func, ast.Name) and node.func.id.startswith("_env_")):
                keys.add(name)
    documented = {line.lstrip("# ").partition("=")[0] for line in (ROOT / ".env.example").read_text().splitlines() if "=" in line}
    assert not keys - documented, sorted(keys - documented)



def test_sync_failures_have_gateway_status(monkeypatch):
    async def failed(**kwargs):
        return {"synced": False, "reason": "CRM request failed"}
    monkeypatch.setattr(integrations, "require_admin_or_internal_service", lambda request: None)
    monkeypatch.setattr(integrations, "sync_order_to_crm", failed)
    app = FastAPI()
    app.include_router(integrations.router)
    response = TestClient(app).post("/api/integrations/crm/sync-order", json={"order_id": 1})
    assert response.status_code == 502
    assert response.json() == {"detail": "CRM request failed"}
