"""Sliding-window anomaly detection per (service, endpoint).

Each key keeps the last 5 minutes of requests in a deque: new requests are
appended on the right and expired ones popped from the left, both O(1).
A sorted list of the same latencies gives p95 without re-sorting.

A continuous breach is one "episode" and produces one Anomaly, so a long outage
does not raise an alert for every request.
"""
from __future__ import annotations

from bisect import bisect_left, insort
from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.logging_config import get_logger
from app.parser import LogRecord
from app.severity import SeverityRules

logger = get_logger(__name__)

ERROR_RATE = "error_rate"
LATENCY_P95 = "latency_p95"


@dataclass(frozen=True)
class DetectorConfig:
    window: timedelta = timedelta(minutes=5)
    error_rate_threshold: float = 0.05   # breach when strictly above 5%
    latency_p95_threshold_ms: float = 500.0
    min_requests: int = 50               # ignore windows too small to judge
    min_errors: int = 5                  # a couple of errors is not an incident
    clear_after: timedelta = timedelta(seconds=60)  # calm time that ends an episode
    severity_rules: SeverityRules = field(default_factory=SeverityRules.from_env)

    def __post_init__(self) -> None:
        if self.window <= timedelta(0) or self.min_requests < 1:
            raise ValueError("window must be positive and min_requests at least 1")


@dataclass(frozen=True)
class Anomaly:
    anomaly_type: str
    service: str
    endpoint: str
    window_start: datetime        # when the breach began
    window_end: datetime          # last time it was still breaching
    observed_value: float         # peak error rate (0-1) or peak p95 (ms)
    threshold: float
    request_count: int            # requests in the window at the peak
    status_counts: dict[int, int]  # 5xx codes in the window at the peak
    severity_rules: SeverityRules = field(default_factory=SeverityRules)

    @property
    def severity(self) -> str:
        if self.anomaly_type == ERROR_RATE:
            return self.severity_rules.for_error_rate(self.observed_value)
        return self.severity_rules.for_latency(self.observed_value, self.threshold)


@dataclass
class _Window:
    """Rolling state for one (service, endpoint)."""

    records: deque[LogRecord] = field(default_factory=deque)
    latencies: list[float] = field(default_factory=list)  # kept sorted
    errors: Counter[int] = field(default_factory=Counter)  # 5xx by status code
    latest: datetime | None = None

    def add(self, record: LogRecord, now: datetime) -> None:
        self.records.append(record)
        insort(self.latencies, record.latency_ms)
        if record.status_code >= 500:
            self.errors[record.status_code] += 1
        self.latest = now

    def evict(self, cutoff: datetime) -> None:
        while self.records and self.records[0].timestamp <= cutoff:
            old = self.records.popleft()
            del self.latencies[bisect_left(self.latencies, old.latency_ms)]
            if old.status_code >= 500:
                self.errors[old.status_code] -= 1

    def p95(self) -> float:
        """Nearest-rank percentile, matching the SQL report."""
        rank = (95 * len(self.latencies) + 99) // 100  # integer ceil(0.95 * n)
        return self.latencies[rank - 1]


@dataclass
class _Episode:
    start: datetime
    last_breach: datetime
    peak: float
    request_count: int
    status_counts: dict[int, int]


class SlidingWindowDetector:
    """Feed records with observe(); call flush() when the stream ends."""

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self._windows: dict[tuple[str, str], _Window] = {}
        self._episodes: dict[tuple[str, str, str], _Episode] = {}

    def observe(self, record: LogRecord) -> list[Anomaly]:
        """Add one request; return episodes that this request closed."""
        key = (record.service, record.endpoint)
        window = self._windows.setdefault(key, _Window())
        now = record.timestamp
        if window.latest is not None and now < window.latest:
            if window.latest - now >= self.config.window:
                logger.warning("late_record_dropped", extra={"endpoint": record.endpoint})
                return []
            # Slightly late: count it as arriving now, so the deque stays ordered.
            now = window.latest
            record = LogRecord(
                now, record.service, record.method, record.endpoint,
                record.status_code, record.latency_ms, record.request_id,
            )
        window.evict(now - self.config.window)
        window.add(record, now)

        total = len(window.records)
        errors = sum(window.errors.values())
        enough = total >= self.config.min_requests
        rate = errors / total
        p95 = window.p95()
        checks = (
            (ERROR_RATE, rate, self.config.error_rate_threshold,
             enough and errors >= self.config.min_errors),
            (LATENCY_P95, p95, self.config.latency_p95_threshold_ms, enough),
        )

        closed: list[Anomaly] = []
        for kind, value, threshold, eligible in checks:
            episode_key = (kind, *key)
            episode = self._episodes.get(episode_key)
            # Close an episode that has been calm (or silent) for long enough.
            if episode and now - episode.last_breach >= self.config.clear_after:
                closed.append(self._close(episode_key))
                episode = None
            if not (eligible and value > threshold):
                continue
            status_counts = {code: n for code, n in window.errors.items() if n > 0}
            if episode is None:
                self._episodes[episode_key] = _Episode(now, now, value, total, status_counts)
                logger.warning(
                    "anomaly_started",
                    extra={"type": kind, "endpoint": key[1], "value": round(value, 4)},
                )
                continue
            episode.last_breach = now
            if value > episode.peak:
                episode.peak = value
                episode.request_count = total
                episode.status_counts = status_counts
        return closed

    def flush(self) -> list[Anomaly]:
        """Close every open episode."""
        return [self._close(key) for key in list(self._episodes)]

    def _close(self, episode_key: tuple[str, str, str]) -> Anomaly:
        kind, service, endpoint = episode_key
        episode = self._episodes.pop(episode_key)
        threshold = (
            self.config.error_rate_threshold
            if kind == ERROR_RATE
            else self.config.latency_p95_threshold_ms
        )
        return Anomaly(
            kind, service, endpoint, episode.start, episode.last_breach,
            episode.peak, threshold, episode.request_count, episode.status_counts,
            self.config.severity_rules,
        )


def detect(records: Iterable[LogRecord], config: DetectorConfig | None = None) -> list[Anomaly]:
    """Batch helper: sort by time, run the detector, return all episodes."""
    detector = SlidingWindowDetector(config)
    anomalies: list[Anomaly] = []
    for record in sorted(records, key=lambda r: r.timestamp):
        anomalies.extend(detector.observe(record))
    anomalies.extend(detector.flush())
    return sorted(anomalies, key=lambda a: (a.window_start, a.endpoint, a.anomaly_type))