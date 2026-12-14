from contextlib import asynccontextmanager

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from server import database
from server.modules import dashboard


@pytest.mark.parametrize("legacy_schema", [False, True])
def test_seeded_dashboard_survives_startup(tmp_path, monkeypatch, app_factory, legacy_schema):
    engine = create_engine(f"sqlite:///{tmp_path / 'shop.db'}")
    monkeypatch.setattr(database, "sync_engine", engine)
    monkeypatch.setattr(database.cfg, "_pg_url", "postgresql://test")
    monkeypatch.setattr(database.cfg, "oracle_dsn", "")
    database.init_tables()
    database.seed_data()
    if legacy_schema:
        with engine.begin() as conn:
            conn.execute(text("DROP INDEX ix_orders_payment_provider_reference"))
            conn.execute(text("ALTER TABLE orders DROP COLUMN payment_provider_reference"))
            conn.execute(text("ALTER TABLE orders DROP COLUMN payment_provider"))
    database.init_tables()
    database.seed_data()

    @asynccontextmanager
    async def get_db():
        with Session(engine) as session:
            class AsyncSession:
                async def scalar(self, query):
                    return session.scalar(query)

                async def execute(self, query):
                    return session.execute(query)
            yield AsyncSession()

    monkeypatch.setattr(dashboard, "get_db", get_db)
    with TestClient(app_factory(dashboard.router), raise_server_exceptions=False) as client:
        response = client.get("/api/dashboard/summary")
    assert response.status_code == 200
    assert response.json()["orders"]["total"] > 0
    assert response.json()["products"]["total"] > 0
    engine.dispose()
