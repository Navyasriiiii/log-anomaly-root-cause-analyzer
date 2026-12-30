"""FastAPI application: health, ingestion, incidents and SQL metrics.

Run with:  uvicorn app.main:app --no-access-log
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app import database
from app.alerts import AlertDispatcher, AlertSettings
from app.ingestion import IngestionService, LocalSource, S3Source
from app.logging_config import configure_logging, get_logger

logger = get_logger(__name__)


@dataclass(frozen=True)
class Settings:
    database_url: str
    log_dir: Path
    s3_bucket: str | None
    s3_prefix: str
    ingest_interval_seconds: float  # 0 disables automatic ingestion
    # Off unless given, so tests that build Settings never send real email.
    alerts: AlertSettings = field(default_factory=AlertSettings)

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            database_url=os.getenv("DATABASE_URL", database.DEFAULT_DATABASE_URL),
            log_dir=Path(os.getenv("LOG_DIR", "logs")),
            s3_bucket=os.getenv("LOG_S3_BUCKET") or None,
            s3_prefix=os.getenv("LOG_S3_PREFIX", ""),
            ingest_interval_seconds=float(os.getenv("INGEST_INTERVAL_SECONDS", "0")),
            alerts=AlertSettings.from_env(),
        )


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    anomaly_type: str
    severity: str
    service: str
    endpoint: str
    window_start: datetime
    window_end: datetime
    observed_value: float
    threshold: float
    request_count: int
    root_cause: str
    runbook: str


class EndpointSummary(BaseModel):
    service: str
    endpoint: str
    requests: int
    errors_5xx: int
    error_rate_pct: float
    avg_latency_ms: float
    p95_latency_ms: float


def build_ingestion_service(settings: Settings, factory: Any) -> IngestionService:
    local = LocalSource(settings.log_dir)
    if settings.alerts.switched_on and settings.alerts.problems():
        logger.error("alerts_misconfigured",
                     extra={"check_variables": settings.alerts.problems()})
    alerts = AlertDispatcher(factory, settings.alerts)
    if settings.s3_bucket:
        return IngestionService(factory, S3Source(settings.s3_bucket, settings.s3_prefix),
                                fallback=local, alerts=alerts)
    return IngestionService(factory, local, alerts=alerts)


async def _poll(service: IngestionService, interval: float) -> None:
    while True:
        try:
            await asyncio.to_thread(service.run)  # keep the event loop responsive
        except Exception:
            logger.exception("scheduled_ingest_failed")
        await asyncio.sleep(interval)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory, so tests can pass their own settings."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging()
        for name in ("uvicorn", "uvicorn.error"):  # route server logs through JSON
            server_logger = logging.getLogger(name)
            server_logger.handlers, server_logger.propagate = [], True
        config = settings or Settings.from_env()
        engine = database.build_engine(config.database_url)
        database.init_db(engine)
        app.state.factory = database.build_session_factory(engine)
        app.state.ingestion = build_ingestion_service(config, app.state.factory)
        poller = None
        if config.ingest_interval_seconds > 0:
            poller = asyncio.create_task(
                _poll(app.state.ingestion, config.ingest_interval_seconds))
        try:
            yield
        finally:
            if poller:
                poller.cancel()
            engine.dispose()

    app = FastAPI(title="Log Anomaly & Root Cause Analyzer", version="1.0.0",
                  lifespan=lifespan)

    @app.get("/dashboard", include_in_schema=False)
    def dashboard() -> FileResponse:
        dashboard_file = Path(__file__).parent / "static" / "dashboard.html"
        return FileResponse(dashboard_file, media_type="text/html")

    @app.middleware("http")
    async def log_requests(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        started = time.perf_counter()
        response = await call_next(request)
        logger.info("http_request", extra={
            "method": request.method, "path": request.url.path,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1)})
        return response

    # Plain `def` endpoints run in a thread pool, so blocking DB calls are safe.
    @app.get("/health")
    def health(request: Request) -> dict[str, str]:
        try:
            with database.session_scope(request.app.state.factory) as session:
                session.execute(text("SELECT 1"))
        except SQLAlchemyError as exc:
            raise HTTPException(503, "database unavailable") from exc
        return {"status": "ok"}

    @app.post("/ingest")
    def ingest(request: Request) -> dict[str, Any]:
        return request.app.state.ingestion.run().to_dict()

    @app.get("/incidents", response_model=list[IncidentOut])
    def incidents(request: Request, limit: int = Query(50, ge=1, le=200),
                  offset: int = Query(0, ge=0),
                  severity: Literal["low", "medium", "high", "critical"] | None = None,
                  ) -> list[Any]:
        with database.session_scope(request.app.state.factory) as session:
            return database.list_incidents(session, limit, offset, severity)

    @app.get("/metrics/severity")
    def metrics_severity(request: Request) -> dict[str, int]:
        with database.session_scope(request.app.state.factory) as session:
            return database.severity_counts(session)

    @app.get("/metrics/summary", response_model=list[EndpointSummary])
    def metrics_summary(
        request: Request,
        window_minutes: int | None = Query(None, ge=1, le=525_600),
    ) -> list[dict[str, Any]]:
        since = (database.utc_now() - timedelta(minutes=window_minutes)
                 if window_minutes else None)
        with database.session_scope(request.app.state.factory) as session:
            return database.endpoint_summary(session, since)

    return app


app = create_app()
