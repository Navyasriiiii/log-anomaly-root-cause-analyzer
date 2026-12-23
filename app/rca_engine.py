"""Rule-based root-cause hints: anomaly -> likely cause and runbook steps.

Rules are plain data: adding a service means adding an entry, not new logic.
The output is a starting hypothesis for the on-call engineer, not a proof.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import hashlib
from app.detector import ERROR_RATE, Anomaly
from app.logging_config import get_logger

logger = get_logger(__name__)
def make_fingerprint(anomaly_type, service, endpoint, window_start, bucket_seconds=300):
    bucket = int(window_start.timestamp()) // bucket_seconds
    key = "|".join((anomaly_type, service, endpoint, str(bucket)))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Advice:
    cause: str
    steps: tuple[str, ...]


@dataclass(frozen=True)
class Diagnosis:
    root_cause: str
    runbook: str


# Keyed by the most frequent 5xx status in the window.
STATUS_ADVICE: dict[int, Advice] = {
    500: Advice("unhandled application exception", (
        "Search application logs for stack traces in the incident window.",
        "Compare the start time with the latest deployment; roll back if they match.",
    )),
    502: Advice("bad or crashing upstream behind the proxy", (
        "Check that upstream processes are alive and not restarting.",
        "Inspect the proxy error log for reset or refused connections.",
    )),
    503: Advice("service unavailable or overloaded", (
        "Check healthy instance count and load balancer target health.",
        "Scale out or shed load if CPU, memory or connections are saturated.",
    )),
    504: Advice("upstream timeout", (
        "Find the slow dependency with traces or downstream latency metrics.",
        "Verify timeouts, retries and circuit breaker settings.",
    )),
}
GENERIC_5XX = Advice("server-side failures", (
    "Read application logs for the incident window.",
    "Check recent deployments and configuration changes.",
))
LATENCY_ADVICE = Advice("slow processing or a slow dependency", (
    "Compare CPU, memory and connection pool usage with the normal baseline.",
    "Review slow database queries and downstream call latency.",
))

# Keyed by endpoint prefix: the dependency most worth checking first.
ENDPOINT_HINTS: dict[str, str] = {
    "/api/payments": "Check the external payment gateway status and its timeout rate.",
    "/api/orders": "Check database locks and the order queue backlog.",
    "/api/products": "Check cache hit ratio and search or catalog database load.",
    "/api/users": "Check the authentication provider and session store.",
}


def _endpoint_hint(endpoint: str) -> str | None:
    for prefix, hint in ENDPOINT_HINTS.items():
        if endpoint == prefix or endpoint.startswith(prefix + "/"):
            return hint
    return None


def diagnose(anomaly: Anomaly) -> Diagnosis:
    if anomaly.anomaly_type == ERROR_RATE:
        dominant: int | None = None
        if anomaly.status_counts:
            # Most frequent code; ties go to the lowest code, so output is stable.
            dominant = min(anomaly.status_counts, key=lambda c: (-anomaly.status_counts[c], c))
        advice = STATUS_ADVICE.get(dominant, GENERIC_5XX) if dominant else GENERIC_5XX
        breakdown = ", ".join(f"{c}: {n}" for c, n in sorted(anomaly.status_counts.items()))
        summary = (
            f"5xx rate peaked at {anomaly.observed_value:.1%} on {anomaly.endpoint} "
            f"({breakdown}). Likely cause: {advice.cause}."
        )
    else:
        advice = LATENCY_ADVICE
        summary = (
            f"p95 latency peaked at {anomaly.observed_value:.0f} ms on {anomaly.endpoint}. "
            f"Likely cause: {advice.cause}."
        )
    hint = _endpoint_hint(anomaly.endpoint)
    steps = ((hint,) if hint else ()) + advice.steps
    runbook = "\n".join(f"{number}. {step}" for number, step in enumerate(steps, 1))
    return Diagnosis(summary, runbook)


def build_incident(anomaly: Anomaly) -> dict[str, Any]:
    """Return the column values expected by database.insert_incident_if_new()."""
    diagnosis = diagnose(anomaly)
    logger.info(
        "incident_diagnosed",
        extra={"type": anomaly.anomaly_type, "endpoint": anomaly.endpoint,
               "severity": anomaly.severity},
    )
    return {
        "fingerprint": make_fingerprint(
            anomaly.anomaly_type, anomaly.service, anomaly.endpoint, anomaly.window_start
        ),
        "anomaly_type": anomaly.anomaly_type,
        "severity": anomaly.severity,
        "service": anomaly.service,
        "endpoint": anomaly.endpoint,
        "window_start": anomaly.window_start,
        "window_end": anomaly.window_end,
        "observed_value": anomaly.observed_value,
        "threshold": anomaly.threshold,
        "request_count": anomaly.request_count,
        "root_cause": diagnosis.root_cause,
        "runbook": diagnosis.runbook,
    }