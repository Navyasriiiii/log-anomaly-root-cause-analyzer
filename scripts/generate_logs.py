"""Simulate Nginx or JSON microservice logs with injectable 5xx/latency spikes.

Examples:
    python scripts/generate_logs.py --spike 5xx
    python scripts/generate_logs.py --format json --spike latency -o logs/app.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Allow `python scripts/generate_logs.py` to import the app package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.logging_config import configure_logging, get_logger  # noqa: E402

logger = get_logger("generate_logs")

ENDPOINTS: tuple[tuple[str, str, str], ...] = (
    ("GET", "/api/products", "catalog-service"),
    ("POST", "/api/orders", "order-service"),
    ("POST", "/api/payments", "payment-service"),
    ("GET", "/api/users", "user-service"),
)
SERVER_ERRORS = (500, 502, 503, 504)
MALFORMED_LINES = (
    '{"timestamp": "2026-01-01T00:00:00Z", "status":',  # truncated JSON
    "-- corrupted line --",
    '10.0.0.1 - - [bad-date] "GET" 999',
    "",
)


@dataclass(frozen=True)
class Config:
    start: datetime
    minutes: int
    rps: float
    spike: str
    spike_start: int
    spike_duration: int
    spike_endpoint: str
    spike_error_rate: float
    malformed_rate: float
    log_format: str


@dataclass(frozen=True)
class Request:
    timestamp: datetime
    ip: str
    method: str
    path: str
    service: str
    status: int
    latency_ms: float
    size: int
    request_id: str


def simulate(config: Config, rng: random.Random) -> Iterator[Request]:
    """Yield requests in time order, applying the spike inside its window."""
    total = int(config.minutes * 60 * config.rps)
    spike_from = config.start + timedelta(minutes=config.spike_start)
    spike_to = spike_from + timedelta(minutes=config.spike_duration)

    for index in range(total):
        timestamp = config.start + timedelta(seconds=index / config.rps)
        method, path, service = rng.choice(ENDPOINTS)
        in_spike = path == config.spike_endpoint and spike_from <= timestamp < spike_to

        # Healthy baseline: about 0.5% errors, median latency about 80 ms.
        status = rng.choice(SERVER_ERRORS) if rng.random() < 0.005 else 200
        latency_ms = rng.lognormvariate(4.4, 0.35)

        if in_spike and config.spike in ("5xx", "both"):
            if rng.random() < config.spike_error_rate:
                status = rng.choice(SERVER_ERRORS)
        if in_spike and config.spike in ("latency", "both"):
            latency_ms *= rng.uniform(8, 15)

        yield Request(
            timestamp=timestamp,
            ip=f"10.0.{rng.randint(0, 9)}.{rng.randint(1, 254)}",
            method=method,
            path=path,
            service=service,
            status=status,
            latency_ms=round(latency_ms, 1),
            size=rng.randint(200, 5000),
            request_id=str(uuid.UUID(int=rng.getrandbits(128), version=4)),
        )


def to_nginx(r: Request) -> str:
    """Nginx "combined" format plus request time (seconds) and request id."""
    when = r.timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'{r.ip} - - [{when}] "{r.method} {r.path} HTTP/1.1" {r.status} {r.size} '
        f'"-" "load-sim/1.0" rt={r.latency_ms / 1000:.4f} request_id={r.request_id}'
    )


def to_json(r: Request) -> str:
    return json.dumps(
        {
            "timestamp": r.timestamp.isoformat(timespec="milliseconds"),
            "service": r.service,
            "method": r.method,
            "path": r.path,
            "status": r.status,
            "latency_ms": r.latency_ms,
            "request_id": r.request_id,
        }
    )


def write_logs(config: Config, output: Path, rng: random.Random, append: bool) -> dict[str, int]:
    formatter = to_nginx if config.log_format == "nginx" else to_json
    output.parent.mkdir(parents=True, exist_ok=True)
    stats = {"requests": 0, "errors_5xx": 0, "malformed": 0}
    with output.open("a" if append else "w", encoding="utf-8", newline="\n") as handle:
        for request in simulate(config, rng):
            if rng.random() < config.malformed_rate:
                handle.write(rng.choice(MALFORMED_LINES) + "\n")
                stats["malformed"] += 1
            handle.write(formatter(request) + "\n")
            stats["requests"] += 1
            stats["errors_5xx"] += request.status >= 500
    return stats


def positive_float(text: str) -> float:
    value = float(text)
    if not value > 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def fraction(text: str) -> float:
    value = float(text)
    if not 0 <= value <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return value


def aware_datetime(text: str) -> datetime:
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate simulated service logs.")
    p.add_argument("-o", "--output", type=Path, default=Path("logs/access.log"))
    p.add_argument("--format", choices=("nginx", "json"), default="nginx", dest="log_format")
    p.add_argument("--minutes", type=int, default=20)
    p.add_argument("--rps", type=positive_float, default=5.0, help="requests per second")
    p.add_argument("--spike", choices=("none", "5xx", "latency", "both"), default="none")
    p.add_argument("--spike-start", type=int, default=10, help="minutes after start")
    p.add_argument("--spike-duration", type=int, default=5, help="minutes")
    p.add_argument("--spike-endpoint", choices=[e[1] for e in ENDPOINTS], default="/api/payments")
    p.add_argument("--spike-error-rate", type=fraction, default=0.4)
    p.add_argument("--malformed-rate", type=fraction, default=0.002)
    p.add_argument("--start", type=aware_datetime, help="ISO-8601; default: now minus --minutes")
    p.add_argument("--seed", type=int, help="make output reproducible (use with --start)")
    p.add_argument("--append", action="store_true", help="add to the file, do not overwrite")
    args = p.parse_args(argv)
    if args.minutes <= 0 or args.spike_duration <= 0 or args.spike_start < 0:
        p.error("--minutes and --spike-duration must be positive; --spike-start cannot be negative")
    if args.spike != "none" and args.spike_start >= args.minutes:
        p.error("--spike-start must be earlier than --minutes, or no spike is generated")
    return args


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    args = parse_args(argv)
    start = args.start or (
        datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=args.minutes)
    )
    config = Config(
        start=start,
        minutes=args.minutes,
        rps=args.rps,
        spike=args.spike,
        spike_start=args.spike_start,
        spike_duration=args.spike_duration,
        spike_endpoint=args.spike_endpoint,
        spike_error_rate=args.spike_error_rate,
        malformed_rate=args.malformed_rate,
        log_format=args.log_format,
    )
    try:
        stats = write_logs(config, args.output, random.Random(args.seed), args.append)
    except OSError:
        logger.exception("log_write_failed", extra={"output": str(args.output)})
        return 1
    logger.info(
        "logs_generated",
        extra={"output": str(args.output), "spike": args.spike, **stats},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())