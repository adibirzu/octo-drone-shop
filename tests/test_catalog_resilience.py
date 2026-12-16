from contextlib import asynccontextmanager
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from server import database, main
from server.modules import catalogue, shop


def test_catalog_recovers_after_products_table_is_lost(monkeypatch, app_factory):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    monkeypatch.setattr(database, "sync_engine", engine)
    monkeypatch.setattr(database, "cfg", SimpleNamespace(use_postgres=True))
    database.init_tables()
    database.seed_data()

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session:
            class AsyncSession:
                async def execute(self, statement, params=None):
                    return session.execute(statement, params or {})
            yield AsyncSession()

    async def no_crm_sync(**kwargs):
        return {"configured": False}

    for module in (database, main, shop, catalogue):
        monkeypatch.setattr(module, "get_db", get_db)
    monkeypatch.setattr(shop, "sync_customers_from_crm", no_crm_sync)
    app = app_factory(shop.router, catalogue.router)
    app.add_api_route("/ready", main.ready)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE products"))
    with TestClient(app, raise_server_exceptions=False) as client:
        before = client.get("/ready")
        assert before.status_code == 503
        assert before.json()["database"] == "connected"
        assert before.json()["schema_ready"] is False
        response = client.get("/api/shop/storefront")
        assert response.status_code == 200
        assert response.json()["products"]
        assert client.get("/api/products").json()["products"]
        assert client.get("/api/shop/locations").status_code == 200
        ready = client.get("/ready")
        assert ready.status_code == 200
        assert ready.json()["schema_ready"] is True
    engine.dispose()


def test_unreachable_database_returns_structured_diagnostics(monkeypatch, app_factory):
    from sqlalchemy.exc import OperationalError

    @asynccontextmanager
    async def broken_db():
        raise OperationalError("unavailable", {}, Exception("offline"))
        yield

    def broken_bootstrap():
        raise RuntimeError("offline")

    monkeypatch.setattr(database, "get_db", broken_db)
    monkeypatch.setattr(main, "get_db", broken_db)
    monkeypatch.setattr(database, "ensure_schema_ready", broken_bootstrap)
    app = app_factory(shop.router, catalogue.router)
    app.add_api_route("/ready", main.ready)
    with TestClient(app) as client:
        ready = client.get("/ready")
        assert ready.status_code == 503
        assert ready.json()["schema_ready"] is False
        for path in ("/api/shop/storefront", "/api/shop/locations", "/api/products"):
            response = client.get(path)
            assert response.status_code == 503
            assert response.json()["detail"]["code"] == "catalog_unavailable"


def test_concurrent_recovery_bootstraps_once(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    tables = set()
    calls = []
    barrier = Barrier(8)
    monkeypatch.setattr(database, "sync_engine", object())
    monkeypatch.setattr(database, "_schema_retry_after", 0.0)
    monkeypatch.setattr(database, "inspect", lambda engine: SimpleNamespace(get_table_names=lambda: list(tables)))

    def initialize(*, recovery):
        calls.append("init")
        tables.update({"products", "orders", "shops"})

    monkeypatch.setattr(database, "init_tables", initialize)
    monkeypatch.setattr(database, "seed_data", lambda: calls.append("seed"))

    def recover():
        barrier.wait()
        database.ensure_schema_ready()

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: recover(), range(8)))
    assert calls == ["init", "seed"]
