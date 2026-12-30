
"""FastAPI application: health, ingestion, incidents and SQL metrics.

Run with: uvicorn app.main:app --no-access-log
"""
from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text, select, desc, func
from sqlalchemy.exc import SQLAlchemyError

from app import database
from app.database import LogEvent, Incident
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
    ingest_interval_seconds: float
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


class AssistantQuestion(BaseModel):
    question: str
    incident_id: int | None = None
    history: list[dict[str, str]] = Field(default_factory=list, max_length=8)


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
        logger.error(
            "alerts_misconfigured",
            extra={"check_variables": settings.alerts.problems()},
        )

    alerts = AlertDispatcher(factory, settings.alerts)

    if settings.s3_bucket:
        return IngestionService(
            factory,
            S3Source(settings.s3_bucket, settings.s3_prefix),
            fallback=local,
            alerts=alerts,
        )

    return IngestionService(factory, local, alerts=alerts)


async def _poll(service: IngestionService, interval: float) -> None:
    while True:
        try:
            await asyncio.to_thread(service.run)
        except Exception:
            logger.exception("scheduled_ingest_failed")

        await asyncio.sleep(interval)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory, so tests can pass their own settings."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging()

        for name in ("uvicorn", "uvicorn.error"):
            server_logger = logging.getLogger(name)
            server_logger.handlers, server_logger.propagate = [], True

        config = settings or Settings.from_env()
        engine = database.build_engine(config.database_url)
        database.init_db(engine)

        app.state.factory = database.build_session_factory(engine)
        app.state.ingestion = build_ingestion_service(
            config, app.state.factory
        )

        poller = None

        if config.ingest_interval_seconds > 0:
            poller = asyncio.create_task(
                _poll(app.state.ingestion, config.ingest_interval_seconds)
            )

        try:
            yield
        finally:
            if poller:
                poller.cancel()

            engine.dispose()

    app = FastAPI(
        title="Log Anomaly & Root Cause Analyzer",
        version="1.0.0",
        lifespan=lifespan,
    )

    @app.get("/dashboard", include_in_schema=False)
    def dashboard() -> FileResponse:
        dashboard_file = (
            Path(__file__).parent / "static" / "dashboard.html"
        )
        return FileResponse(dashboard_file, media_type="text/html")

    @app.middleware("http")
    async def log_requests(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        started = time.perf_counter()
        response = await call_next(request)

        logger.info(
            "http_request",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round(
                    (time.perf_counter() - started) * 1000, 1
                ),
            },
        )

        return response

    @app.get("/health")
    def health(request: Request) -> dict[str, str]:
        try:
            with database.session_scope(
                request.app.state.factory
            ) as session:
                session.execute(text("SELECT 1"))

        except SQLAlchemyError as exc:
            raise HTTPException(
                503, "database unavailable"
            ) from exc

        return {"status": "ok"}

    @app.post("/ingest")
    def ingest(request: Request) -> dict[str, Any]:
        if os.getenv(
            "INGEST_REQUIRE_AUTH", "false"
        ).lower() in {"1", "true", "yes"}:

            expected_key = os.getenv("INGEST_API_KEY", "")
            provided_key = request.headers.get("X-Ingest-Key", "")

            if not expected_key or not secrets.compare_digest(
                provided_key, expected_key
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid or missing ingestion key",
                )

        return request.app.state.ingestion.run().to_dict()

    @app.get("/incidents", response_model=list[IncidentOut])
    def incidents(
        request: Request,
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        severity: Literal[
            "low", "medium", "high", "critical"
        ] | None = None,
    ) -> list[Any]:

        with database.session_scope(
            request.app.state.factory
        ) as session:
            return database.list_incidents(
                session, limit, offset, severity
            )

    @app.get("/logs")
    def logs(
        request: Request,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        service: str | None = None,
        status_min: int | None = Query(None, ge=100, le=599),
        q: str | None = Query(None, max_length=200),
    ) -> dict[str, Any]:
        """Search recent parsed log events."""

        with database.session_scope(
            request.app.state.factory
        ) as session:

            query = select(LogEvent).order_by(
                desc(LogEvent.occurred_at),
                desc(LogEvent.id),
            )

            if service:
                query = query.where(
                    LogEvent.service == service
                )

            if status_min is not None:
                query = query.where(
                    LogEvent.status_code >= status_min
                )

            if q:
                pattern = f"%{q}%"
                query = query.where(
                    LogEvent.endpoint.ilike(pattern)
                    | LogEvent.service.ilike(pattern)
                )

            total = (
                session.scalar(
                    select(func.count()).select_from(
                        query.subquery()
                    )
                ) or 0
            )

            rows = session.scalars(
                query.offset(offset).limit(limit)
            ).all()

            return {
                "total": total,
                "items": [
                    {
                        "id": row.id,
                        "occurred_at": row.occurred_at.isoformat(),
                        "service": row.service,
                        "method": row.method,
                        "endpoint": row.endpoint,
                        "status_code": row.status_code,
                        "latency_ms": round(row.latency_ms, 1),
                        "source_uri": row.source_uri,
                    }
                    for row in rows
                ],
            }

    @app.post("/assistant/chat")
    def assistant_chat(
        payload: AssistantQuestion,
        request: Request,
    ) -> dict[str, Any]:
        """Answer from database evidence; use local Ollama when available."""

        question = payload.question.strip()

        if not question:
            raise HTTPException(422, "question cannot be empty")

        with database.session_scope(
            request.app.state.factory
        ) as session:

            incidents = database.list_incidents(
                session, limit=12, offset=0
            )

            if payload.incident_id is not None:
                selected = session.get(
                    Incident, payload.incident_id
                )

                if selected is None:
                    raise HTTPException(
                        404, "incident not found"
                    )

                incidents = [selected]

            metrics = database.endpoint_summary(session)
            counts = database.severity_counts(session)

            event_count = (
                session.scalar(
                    select(func.count()).select_from(LogEvent)
                ) or 0
            )

        evidence = {
            "total_parsed_events": event_count,
            "incident_counts_by_severity": counts,
            "endpoint_metrics": metrics[:12],
            "incidents": [
                {
                    "id": x.id,
                    "severity": x.severity,
                    "type": x.anomaly_type,
                    "service": x.service,
                    "endpoint": x.endpoint,
                    "observed": x.observed_value,
                    "threshold": x.threshold,
                    "request_count": x.request_count,
                    "root_cause": x.root_cause,
                    "runbook": x.runbook,
                    "window_start": x.window_start.isoformat(),
                }
                for x in incidents
            ],
        }

        import json
        import urllib.request
        import urllib.error

        prompt = (
            "You are Log Anomaly Analyzer's incident assistant. "
            "Answer only using the database evidence below. "
            "Clearly say when evidence is insufficient. "
            "Do not invent log lines, causes, or actions. "
            "Explain severity and suggest safe diagnostic next steps.\n"
            "DATABASE EVIDENCE:\n"
            + json.dumps(evidence, default=str)
            + "\n\nUSER QUESTION:\n"
            + question
        )

        model = os.getenv("OLLAMA_MODEL", "llama3.2")

        try:
            history = [
                {
                    "role": item.get("role"),
                    "content": str(
                        item.get("content", "")
                    )[:4000],
                }
                for item in payload.history[-8:]
                if item.get("role") in {"user", "assistant"}
                and item.get("content")
            ]

            messages = [
                {
                    "role": "system",
                    "content": (
                        "You are a careful incident response assistant. "
                        "Use only the supplied database evidence for claims "
                        "about this system. Clearly label hypotheses and "
                        "say when evidence is insufficient. Never invent "
                        "log lines or events."
                    ),
                },
                *history,
                {"role": "user", "content": prompt},
            ]

            body = json.dumps(
                {
                    "model": model,
                    "stream": False,
                    "messages": messages,
                }
            ).encode()

            req = urllib.request.Request(
                os.getenv(
                    "OLLAMA_HOST",
                    "http://localhost:11434",
                ) + "/api/chat",
                data=body,
                headers={"Content-Type": "application/json"},
            )

            with urllib.request.urlopen(
                req, timeout=45
            ) as response:
                result = json.loads(
                    response.read().decode()
                )

            return {
                "answer": result.get(
                    "message", {}
                ).get(
                    "content",
                    "No response from local model.",
                ),
                "provider": "ollama",
                "model": model,
                "evidence": evidence,
            }

        except (
            OSError,
            ValueError,
            KeyError,
            urllib.error.URLError,
        ):
            return {
                "answer": (
                    f"I couldn't reach Ollama ({model}). "
                    f"I can still show the current database snapshot: "
                    f"{event_count:,} parsed events; "
                    f"{sum(counts.values()):,} recorded incidents "
                    f"(critical {counts['critical']}, "
                    f"high {counts['high']}, "
                    f"medium {counts['medium']}, "
                    f"low {counts['low']}). "
                    "Start Ollama and pull the configured model "
                    "to enable conversational analysis. "
                    "This fallback is a database summary, "
                    "not an AI-generated diagnosis."
                ),
                "provider": "database_fallback",
                "model": None,
                "evidence": evidence,
            }

    @app.get("/metrics/severity")
    def metrics_severity(
        request: Request,
    ) -> dict[str, int]:
        with database.session_scope(
            request.app.state.factory
        ) as session:
            return database.severity_counts(session)

    @app.get(
        "/metrics/summary",
        response_model=list[EndpointSummary],
    )
    def metrics_summary(
        request: Request,
        window_minutes: int | None = Query(
            None, ge=1, le=525_600
        ),
    ) -> list[dict[str, Any]]:

        since = (
            database.utc_now()
            - timedelta(minutes=window_minutes)
            if window_minutes
            else None
        )

        with database.session_scope(
            request.app.state.factory
        ) as session:
            return database.endpoint_summary(
                session, since
            )

    return app


app = create_app()
