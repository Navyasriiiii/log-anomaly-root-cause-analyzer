"""Turn raw Nginx or JSON microservice log lines into validated LogRecords.

Log files are untrusted input. A bad line raises ParseError, and parse_lines()
counts and skips it, so one corrupt line never stops an ingestion run.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.logging_config import get_logger

logger = get_logger(__name__)

MAX_LINE_LENGTH = 16_384  # guard against runaway or binary "lines"

_NGINX = re.compile(
    r'^\S+ \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?:\d+|-) "[^"]*" "[^"]*" '
    r'rt=(?P<seconds>\d+(?:\.\d+)?)(?: request_id=(?P<request_id>\S+))?\s*$'
)
# Path segments that are numeric IDs or UUIDs.
_ID_SEGMENT = re.compile(
    r"/(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?=/|$)"
)
# Nginx access logs carry no service name, so derive it from the route.
_SERVICE_BY_PREFIX = {
    "/api/products": "catalog-service",
    "/api/orders": "order-service",
    "/api/payments": "payment-service",
    "/api/users": "user-service",
}


class ParseError(ValueError):
    """A line that cannot be turned into a LogRecord."""


@dataclass(frozen=True, slots=True)
class LogRecord:
    """One request, in the same shape whatever the source format."""

    timestamp: datetime
    service: str
    method: str
    endpoint: str
    status_code: int
    latency_ms: float
    request_id: str | None = None

    def to_row(self, source_uri: str, line_offset: int) -> dict[str, Any]:
        """Map to the log_events columns used by database.insert_events()."""
        return {
            "source_uri": source_uri,
            "line_offset": line_offset,
            "occurred_at": self.timestamp,
            "service": self.service,
            "method": self.method,
            "endpoint": self.endpoint,
            "status_code": self.status_code,
            "latency_ms": self.latency_ms,
        }


@dataclass
class ParseStats:
    parsed: int = 0
    malformed: int = 0
    blank: int = 0
    samples: list[str] = field(default_factory=list)  # first few errors only


def normalize_endpoint(path: str) -> str:
    """Drop the query string and collapse IDs: /api/users/42?x=1 -> /api/users/{id}.

    Without this every user ID becomes its own "endpoint", and no group ever
    has enough traffic to be judged.
    """
    path = path.split("?", 1)[0].split("#", 1)[0]
    path = _ID_SEGMENT.sub("/{id}", path)
    return (path.rstrip("/") or "/")[:512]


def service_for(endpoint: str) -> str:
    for prefix, service in _SERVICE_BY_PREFIX.items():
        if endpoint == prefix or endpoint.startswith(prefix + "/"):
            return service
    return "nginx"


def _build(
    timestamp: datetime, service: str | None, method: str, path: str,
    status: int, latency_ms: float, request_id: str | None,
) -> LogRecord:
    """Validation shared by both formats."""
    if timestamp.tzinfo is None:
        raise ParseError("timestamp has no timezone")
    if not 100 <= status <= 599:
        raise ParseError(f"status out of range: {status}")
    if not math.isfinite(latency_ms) or latency_ms < 0:
        raise ParseError("latency must be a finite, non-negative number")
    endpoint = normalize_endpoint(path)
    return LogRecord(
        timestamp=timestamp.astimezone(timezone.utc),
        service=(service or service_for(endpoint))[:128],
        method=method.upper()[:16],
        endpoint=endpoint,
        status_code=status,
        latency_ms=float(latency_ms),
        request_id=request_id,
    )


def _text(data: dict[str, Any], key: str) -> str:
    value = data[key]
    if not isinstance(value, str) or not value:
        raise ParseError(f"'{key}' must be a non-empty string")
    return value


def _parse_json(line: str) -> LogRecord:
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ParseError("JSON line is not an object")
    status, latency = data["status"], data["latency_ms"]
    # bool is a subclass of int in Python, so reject it explicitly.
    if type(status) is not int:
        raise ParseError("'status' must be an integer")
    if type(latency) not in (int, float):
        raise ParseError("'latency_ms' must be a number")
    request_id = data.get("request_id")
    return _build(
        datetime.fromisoformat(_text(data, "timestamp")),
        _text(data, "service"),
        _text(data, "method"),
        _text(data, "path"),
        status,
        latency,
        None if request_id is None else str(request_id),
    )


def _parse_nginx(line: str) -> LogRecord:
    match = _NGINX.match(line)
    if match is None:
        raise ParseError("not a recognised Nginx line (rt= is required)")
    return _build(
        datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z"),
        None,
        match["method"],
        match["path"],
        int(match["status"]),
        float(match["seconds"]) * 1000,
        match["request_id"],
    )


def parse_line(line: str) -> LogRecord:
    """Parse one line, auto-detecting the format. Raises ParseError."""
    if len(line) > MAX_LINE_LENGTH:
        raise ParseError("line too long")
    line = line.strip()
    try:
        return _parse_json(line) if line.startswith("{") else _parse_nginx(line)
    except ParseError:
        raise
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise ParseError(f"{type(exc).__name__}: {exc}"[:200]) from exc


def parse_lines(
    lines: Iterable[tuple[int, str]], stats: ParseStats
) -> Iterator[tuple[int, LogRecord]]:
    """Yield (offset, record) for good lines and record the rest in `stats`."""
    for offset, line in lines:
        if not line.strip():
            stats.blank += 1
            continue
        try:
            record = parse_line(line)
        except ParseError as exc:
            stats.malformed += 1
            if len(stats.samples) < 5:  # sampled, so bad files cannot flood logs
                stats.samples.append(str(exc))
                logger.warning("malformed_line", extra={"offset": offset, "reason": str(exc)})
            continue
        stats.parsed += 1
        yield offset, record