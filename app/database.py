"""Persistence layer: SQLAlchemy models, idempotent writes and SQL reporting.

Idempotency is enforced by database UNIQUE constraints, not by "check, then
insert" code, so it still holds if two workers process the same file at once:

  * log_events: one row per (source_uri, line_offset)
  * incidents:  one row per fingerprint
  * checkpoints: one row per source_uri, saved in the same transaction as events
  * alerts:      one row per incident fingerprint, so one email per incident

SQLite is the default. Set DATABASE_URL to use PostgreSQL, for example
postgresql+psycopg://user:password@localhost:5432/analyzer
"""
from __future__ import annotations

import hashlib
import os
os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    DateTime,
    Engine,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    case,
    create_engine,
    func,
    or_,
    select,
    update,
)
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.types import TypeDecorator

from app.logging_config import get_logger
from app.severity import LEVELS

logger = get_logger(__name__)

DEFAULT_DATABASE_URL = "sqlite:///./analyzer.db"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator[datetime]):
    """Always store UTC and always return timezone-aware values.

    SQLite silently drops timezone information; this keeps SQLite and
    PostgreSQL behaving the same.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime rejected; supply a timezone")
        return value.astimezone(timezone.utc)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class Base(DeclarativeBase):
    pass


class FileCheckpoint(Base):
    """How far each log source has been consumed."""

    __tablename__ = "file_checkpoints"

    source_uri: Mapped[str] = mapped_column(String(1024), primary_key=True)
    byte_offset: Mapped[int] = mapped_column(Integer, default=0)
    # SHA-256 of the consumed bytes: detects rotation, truncation and renames.
    content_hash: Mapped[str] = mapped_column(String(64), index=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)


class LogEvent(Base):
    """One parsed request. The raw material for SQL reporting."""

    __tablename__ = "log_events"
    __table_args__ = (
        UniqueConstraint("source_uri", "line_offset", name="uq_event_position"),
        Index("ix_events_time", "occurred_at"),
        Index("ix_events_endpoint_time", "endpoint", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_uri: Mapped[str] = mapped_column(String(1024))
    line_offset: Mapped[int] = mapped_column(Integer)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime)
    service: Mapped[str] = mapped_column(String(128))
    method: Mapped[str] = mapped_column(String(16))
    endpoint: Mapped[str] = mapped_column(String(512))
    status_code: Mapped[int] = mapped_column(Integer)
    latency_ms: Mapped[float] = mapped_column(Float)


class Incident(Base):
    """A detected anomaly together with its root-cause advice."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    anomaly_type: Mapped[str] = mapped_column(String(32))  # error_rate | latency_p95
    severity: Mapped[str] = mapped_column(String(16))
    service: Mapped[str] = mapped_column(String(128))
    endpoint: Mapped[str] = mapped_column(String(512))
    window_start: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    window_end: Mapped[datetime] = mapped_column(UTCDateTime)
    observed_value: Mapped[float] = mapped_column(Float)
    threshold: Mapped[float] = mapped_column(Float)
    request_count: Mapped[int] = mapped_column(Integer)
    root_cause: Mapped[str] = mapped_column(Text)
    runbook: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)


class IncidentAlert(Base):
    """Email state for one incident. Kept even if the incident is merged away."""

    __tablename__ = "incident_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # The fingerprint, not incidents.id: SQLite can reuse the id of a deleted row.
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    # Set when this incident was merged: the fingerprint of the survivor.
    merged_into: Mapped[str | None] = mapped_column(String(64), index=True, default=None)
    # pending | sending | sent | unknown | failed | skipped
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(255), default=None)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)


# ---------------------------------------------------------------- connections

def build_engine(url: str | None = None) -> Engine:
    url = url or os.getenv("DATABASE_URL", DEFAULT_DATABASE_URL)
    # FastAPI may use a connection from a different thread than created it.
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, pool_pre_ping=True)


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    """Create missing tables. Production would use Alembic migrations."""
    Base.metadata.create_all(engine)
    logger.info("database_ready", extra={"dialect": engine.dialect.name})


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """One transaction: commit everything, or roll everything back."""
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("transaction_rolled_back")
        raise
    finally:
        session.close()


# -------------------------------------------------------------- idempotent writes

def _insert(session: Session, model: type[Base]) -> Any:
    """Return the dialect's INSERT, which supports ON CONFLICT."""
    dialect = session.get_bind().dialect.name
    if dialect == "sqlite":
        return sqlite.insert(model)
    if dialect == "postgresql":
        return postgresql.insert(model)
    raise NotImplementedError(f"unsupported database dialect: {dialect}")


def insert_events(session: Session, events: Sequence[dict[str, Any]]) -> int:
    """Insert events, skipping positions already stored. Returns rows added."""
    if not events:
        return 0
    statement = (
        _insert(session, LogEvent)
        .on_conflict_do_nothing(index_elements=["source_uri", "line_offset"])
        .returning(LogEvent.id)
    )
    return len(session.execute(statement, list(events)).all())


def make_fingerprint(
    anomaly_type: str, service: str, endpoint: str, window_start: datetime,
    bucket_seconds: int = 300,
) -> str:
    """Stable incident identity: same problem in the same 5-minute bucket.

    It deliberately ignores the file name, so a copied log cannot raise the
    same incident twice.
    """
    bucket = int(window_start.timestamp()) // bucket_seconds
    key = "|".join((anomaly_type, service, endpoint, str(bucket)))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def insert_incident_if_new(session: Session, values: dict[str, Any]) -> bool:
    """Insert an incident unless its fingerprint exists. True if inserted."""
    statement = (
        _insert(session, Incident)
        .values(**values)
        .on_conflict_do_nothing(index_elements=["fingerprint"])
        .returning(Incident.id)
    )
    return session.execute(statement).first() is not None


def get_checkpoint(session: Session, source_uri: str) -> FileCheckpoint | None:
    return session.get(FileCheckpoint, source_uri)


def save_checkpoint(
    session: Session, source_uri: str, byte_offset: int, content_hash: str
) -> None:
    """Create or move a checkpoint (upsert)."""
    changes = {
        "byte_offset": byte_offset,
        "content_hash": content_hash,
        "updated_at": utc_now(),
    }
    statement = _insert(session, FileCheckpoint).values(source_uri=source_uri, **changes)
    session.execute(
        statement.on_conflict_do_update(index_elements=["source_uri"], set_=changes)
    )


def content_already_processed(session: Session, content_hash: str) -> bool:
    """True if identical content was consumed before, under any name."""
    query = select(FileCheckpoint.source_uri).where(
        FileCheckpoint.content_hash == content_hash
    )
    return session.execute(query.limit(1)).first() is not None


# ---------------------------------------------------------------- email alerts

def _alerts_for(session: Session, fingerprints: Sequence[str]) -> list[IncidentAlert]:
    """Alert history of these incidents, including ones merged into them."""
    query = select(IncidentAlert).where(or_(
        IncidentAlert.fingerprint.in_(fingerprints),
        IncidentAlert.merged_into.in_(fingerprints),
    )).order_by(IncidentAlert.id)
    return list(session.scalars(query))


def queue_alert(session: Session, fingerprint: str) -> None:
    """Add a pending alert unless this incident already has alert history."""
    if _alerts_for(session, [fingerprint]):
        return
    session.execute(
        _insert(session, IncidentAlert)
        .values(fingerprint=fingerprint)
        .on_conflict_do_nothing(index_elements=["fingerprint"])
    )


def merge_alerts(session: Session, survivor: str, merged: Sequence[str]) -> None:
    """Link the history of merged incidents to the survivor; allow one email at most."""
    alerts = _alerts_for(session, [survivor, *merged])
    for alert in alerts:
        alert.merged_into = None if alert.fingerprint == survivor else survivor
    handled = any(a.status in ("sent", "sending", "unknown") for a in alerts)
    waiting = sorted((a for a in alerts if a.status == "pending"),
                     key=lambda a: a.fingerprint != survivor)  # survivor's first
    for alert in waiting if handled else waiting[1:]:
        alert.status = "skipped"
    session.flush()


def alerts_with_status(session: Session, status: str) -> list[str]:
    query = select(IncidentAlert.fingerprint).where(IncidentAlert.status == status)
    return list(session.scalars(query))


def pending_alert_ids(session: Session) -> list[int]:
    query = select(IncidentAlert.id).where(IncidentAlert.status == "pending")
    return list(session.scalars(query.order_by(IncidentAlert.id)))


def claim_alert(session: Session, alert_id: int) -> tuple[IncidentAlert, Incident | None] | None:
    """Move pending -> sending in one statement, so only one sender can win."""
    claimed = session.execute(
        update(IncidentAlert)
        .where(IncidentAlert.id == alert_id, IncidentAlert.status == "pending")
        .values(status="sending", attempts=IncidentAlert.attempts + 1)
    ).rowcount
    if claimed != 1:
        return None
    alert = session.get(IncidentAlert, alert_id)
    assert alert is not None
    incident = session.scalars(select(Incident).where(
        Incident.fingerprint == (alert.merged_into or alert.fingerprint))).first()
    return alert, incident


def finish_alert(session: Session, alert_id: int, status: str, error: str | None) -> None:
    alert = session.get(IncidentAlert, alert_id)
    assert alert is not None
    alert.status = status
    alert.last_error = error[:255] if error else None
    if status == "sent":
        alert.sent_at = utc_now()


# --------------------------------------------------------------- SQL reporting

def list_incidents(session: Session, limit: int = 50, offset: int = 0,
                   severity: str | None = None) -> list[Incident]:
    query = (
        select(Incident)
        .order_by(Incident.window_start.desc(), Incident.id.desc())
        .limit(limit)
        .offset(offset)
    )
    if severity is not None:
        query = query.where(Incident.severity == severity)
    return list(session.scalars(query))


def severity_counts(session: Session) -> dict[str, int]:
    """Number of incidents at each level, including levels with none."""
    query = select(Incident.severity, func.count()).group_by(Incident.severity)
    found = dict(session.execute(query).all())
    return {level: found.get(level, 0) for level in LEVELS}


def endpoint_summary(session: Session, since: datetime | None = None) -> list[dict[str, Any]]:
    """Per-endpoint requests, 5xx rate, average latency and nearest-rank p95.

    SQLite has no PERCENTILE_CONT, so window functions rank each latency within
    its endpoint. The same query runs on PostgreSQL.
    """
    ranked_query = select(
        LogEvent.service,
        LogEvent.endpoint,
        LogEvent.status_code,
        LogEvent.latency_ms,
        func.row_number()
        .over(partition_by=(LogEvent.service, LogEvent.endpoint), order_by=LogEvent.latency_ms)
        .label("latency_rank"),
        func.count()
        .over(partition_by=(LogEvent.service, LogEvent.endpoint))
        .label("group_size"),
    )
    if since is not None:
        ranked_query = ranked_query.where(LogEvent.occurred_at >= since)
    ranked = ranked_query.subquery()

    errors = func.sum(case((ranked.c.status_code >= 500, 1), else_=0))
    # First latency whose rank covers 95% of the group (integer math, no CEIL).
    p95 = func.min(
        case((ranked.c.latency_rank * 100 >= ranked.c.group_size * 95, ranked.c.latency_ms))
    )
    query = (
        select(
            ranked.c.service,
            ranked.c.endpoint,
            func.count().label("requests"),
            errors.label("errors_5xx"),
            func.avg(ranked.c.latency_ms).label("avg_latency_ms"),
            p95.label("p95_latency_ms"),
        )
        .group_by(ranked.c.service, ranked.c.endpoint)
        .order_by(errors.desc(), ranked.c.endpoint)
    )
    return [
        {
            "service": row.service,
            "endpoint": row.endpoint,
            "requests": row.requests,
            "errors_5xx": int(row.errors_5xx),
            "error_rate_pct": round(100 * int(row.errors_5xx) / row.requests, 2),
            "avg_latency_ms": round(float(row.avg_latency_ms), 1),
            "p95_latency_ms": round(float(row.p95_latency_ms), 1),
        }
        for row in session.execute(query)
    ]