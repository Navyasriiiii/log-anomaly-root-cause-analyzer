"""Run detection over stored events and reconcile the results with known incidents.

Ingestion is incremental, so one outage can arrive in several pieces. Detection
therefore reads recent history from the database (not only the new lines), and
an anomaly that overlaps an existing incident extends it instead of adding one.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Incident, LogEvent, insert_incident_if_new
from app.detector import Anomaly, DetectorConfig, detect
from app.logging_config import get_logger
from app.parser import LogRecord
from app.rca_engine import build_incident

logger = get_logger(__name__)


def _load_records(session: Session, first: datetime, last: datetime,
                  config: DetectorConfig) -> list[LogRecord]:
    """Events around [first, last], widened to cover any incident already there."""
    low, high = first - config.window, last + config.window
    nearby = session.scalars(
        select(Incident).where(Incident.window_end >= low, Incident.window_start <= high)
    ).all()
    if nearby:
        low = min(low, min(i.window_start for i in nearby) - config.window)
        high = max(high, max(i.window_end for i in nearby) + config.window)
    query = (
        select(LogEvent)
        .where(LogEvent.occurred_at >= low, LogEvent.occurred_at <= high)
        .order_by(LogEvent.occurred_at, LogEvent.id)
    )
    return [
        LogRecord(e.occurred_at, e.service, e.method, e.endpoint, e.status_code, e.latency_ms)
        for e in session.scalars(query)
    ]


def _overlapping(session: Session, anomaly: Anomaly, config: DetectorConfig) -> list[Incident]:
    query = (
        select(Incident)
        .where(
            Incident.anomaly_type == anomaly.anomaly_type,
            Incident.service == anomaly.service,
            Incident.endpoint == anomaly.endpoint,
            Incident.window_start <= anomaly.window_end + config.clear_after,
            Incident.window_end >= anomaly.window_start - config.clear_after,
        )
        .order_by(Incident.window_start)
    )
    return list(session.scalars(query))


def _extend(incident: Incident, others: list[Incident], values: dict) -> None:
    """Widen the time range and keep the diagnosis from the highest peak."""
    start = min([values["window_start"], incident.window_start, *(o.window_start for o in others)])
    end = max([values["window_end"], incident.window_end, *(o.window_end for o in others)])
    peak = max([incident, *others], key=lambda i: i.observed_value)
    source = values if values["observed_value"] >= peak.observed_value else {
        name: getattr(peak, name)
        for name in ("observed_value", "severity", "request_count", "root_cause", "runbook")
    }
    for name in ("observed_value", "severity", "request_count", "root_cause", "runbook"):
        setattr(incident, name, source[name])
    incident.window_start, incident.window_end = start, end


def correlate(session: Session, first: datetime, last: datetime,
              config: DetectorConfig) -> int:
    """Detect anomalies touching [first, last]. Returns the number of new incidents."""
    created = 0
    for anomaly in detect(_load_records(session, first, last, config), config):
        if anomaly.window_end < first:  # history only; it was judged earlier
            continue
        values = build_incident(anomaly)
        matches = _overlapping(session, anomaly, config)
        if matches:
            keep, *extra = matches
            _extend(keep, extra, values)
            for duplicate in extra:  # two incidents now joined by late data
                session.delete(duplicate)
            session.flush()
        elif insert_incident_if_new(session, values):
            created += 1
            logger.warning("incident_created", extra={
                "type": anomaly.anomaly_type, "endpoint": anomaly.endpoint,
                "severity": anomaly.severity})
    return created