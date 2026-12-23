"""Structured (one JSON object per line) logging shared by every module.

Why JSON: log platforms such as CloudWatch Logs Insights can filter on fields
directly, with no fragile regex over free-text messages.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any

# Attributes present on every LogRecord. Anything else arrived through `extra=`.
_STANDARD_ATTRS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """Render a LogRecord, including its `extra` fields, as a JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS and key not in payload:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        # default=str keeps logging from crashing on datetimes, Paths, etc.
        return json.dumps(payload, default=str)


def configure_logging(level: str | None = None) -> None:
    """Install the JSON handler on the root logger. Safe to call repeatedly."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]  # replace, never stack, so lines are not duplicated
    root.setLevel((level or os.getenv("LOG_LEVEL", "INFO")).upper())


def get_logger(name: str) -> logging.Logger:
    """Return a module logger; output format is set by configure_logging()."""
    return logging.getLogger(name)