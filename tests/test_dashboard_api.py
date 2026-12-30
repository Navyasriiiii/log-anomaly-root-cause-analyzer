from pathlib import Path
from urllib.error import URLError

import pytest
from fastapi.testclient import TestClient

from app import database
from app.main import Settings, create_app
from app.parser import LogRecord
from datetime import datetime, timezone


@pytest.fixture
def client(tmp_path, monkeypatch):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'dashboard.db'}",
        log_dir=tmp_path,
        s3_bucket=None,
        s3_prefix="",
        ingest_interval_seconds=0,
    )
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


def test_log_explorer_returns_parsed_events(client):
    record = LogRecord(datetime(2026, 12, 30, tzinfo=timezone.utc), "checkout", "GET",
                       "/api/pay", 503, 812.5)
    # Seed the same database used by the API through its application session factory.
    # app.state is populated by TestClient lifespan; use the SQLAlchemy factory directly.
    with database.session_scope(client.app.state.factory) as session:
        database.insert_events(session, [record.to_row("fixture.log", 0)])

    response = client.get("/logs?status_min=500")
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 1
    assert payload["items"][0]["service"] == "checkout"
    assert payload["items"][0]["status_code"] == 503


def test_assistant_fallback_is_explicit_and_includes_db_evidence(client, monkeypatch):
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(URLError("offline")))
    response = client.post("/assistant/chat", json={"question": "What is happening?"})
    assert response.status_code == 200
    assert response.json()["provider"] == "database_fallback"
    assert "not an AI-generated diagnosis" in response.json()["answer"]
    assert "total_parsed_events" in response.json()["evidence"]


def test_dashboard_page_loads(client):
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "Log Explorer" in response.text
    assert "AI Assistant" in response.text
