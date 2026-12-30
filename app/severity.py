"""Severity rules: how far past its limit did an anomaly go?

  Severity   5xx error rate (peak)   p95 latency (peak, x the latency limit)
  low        below 7.5%              below 1.5x   (750 ms)
  medium     7.5% or more            1.5x or more (750 ms)
  high       10% or more             2x or more   (1000 ms)
  critical   25% or more             4x or more   (2000 ms)

Only anomalies are classified, so "low" still means the detector's limit
(5% errors or 500 ms) was crossed. The numbers are a team choice, not an
industry standard. Each can be changed with an environment variable.
"""
from __future__ import annotations

import math
import os
from dataclasses import dataclass

LEVELS = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class SeverityRules:
    """Lowest value that earns each level. Anything smaller is "low"."""

    error_medium_pct: float = 7.5
    error_high_pct: float = 10.0
    error_critical_pct: float = 25.0
    latency_medium_multiple: float = 1.5
    latency_high_multiple: float = 2.0
    latency_critical_multiple: float = 4.0

    def __post_init__(self) -> None:
        errors = (self.error_medium_pct, self.error_high_pct, self.error_critical_pct)
        latency = (self.latency_medium_multiple, self.latency_high_multiple,
                   self.latency_critical_multiple)
        if not (0 < errors[0] < errors[1] < errors[2] <= 100):
            raise ValueError(
                "SEVERITY_ERROR_* values must satisfy 0 < medium < high < critical <= 100")
        if not (1 < latency[0] < latency[1] < latency[2] and math.isfinite(latency[2])):
            raise ValueError(
                "SEVERITY_LATENCY_* values must satisfy 1 < medium < high < critical")

    @classmethod
    def from_env(cls) -> SeverityRules:
        """Read SEVERITY_<FIELD NAME>, keeping the default when unset or empty."""
        values: dict[str, float] = {}
        for name in cls.__dataclass_fields__:
            variable = f"SEVERITY_{name.upper()}"
            raw = os.getenv(variable, "").strip()
            if not raw:
                continue
            try:
                values[name] = float(raw)
            except ValueError:
                raise ValueError(f"{variable} must be a number, got {raw!r}") from None
        return cls(**values)

    def for_error_rate(self, rate: float) -> str:
        """`rate` is a fraction: 0.075 means 7.5%."""
        # Rounding stops tiny float errors from moving a value across a boundary.
        return self._pick(round(rate * 100, 9), self.error_medium_pct,
                          self.error_high_pct, self.error_critical_pct)

    def for_latency(self, p95_ms: float, limit_ms: float) -> str:
        return self._pick(round(p95_ms / limit_ms, 9), self.latency_medium_multiple,
                          self.latency_high_multiple, self.latency_critical_multiple)

    @staticmethod
    def _pick(value: float, medium: float, high: float, critical: float) -> str:
        if value >= critical:
            return "critical"
        if value >= high:
            return "high"
        return "medium" if value >= medium else "low"
