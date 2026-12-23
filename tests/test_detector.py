
from datetime import datetime, timedelta, timezone

import pytest

from app.detector import (
    ERROR_RATE,
    LATENCY_P95,
    Anomaly,
    DetectorConfig,
    SlidingWindowDetector,
    detect,
)
from app.parser import LogRecord


def make_record(
    second,
    status_code=200,
    latency_ms=100.0,
    service="payment-service",
    endpoint="/api/payments",
):
    timestamp = datetime(2026, 12, 23, tzinfo=timezone.utc) + timedelta(
        seconds=second
    )

    return LogRecord(
        timestamp=timestamp,
        service=service,
        method="GET",
        endpoint=endpoint,
        status_code=status_code,
        latency_ms=latency_ms,
        request_id=f"request-{second}-{status_code}",
    )


def test_detector_config_defaults():
    config = DetectorConfig()

    assert config.window == timedelta(minutes=5)
    assert config.error_rate_threshold == 0.05
    assert config.min_requests == 50


def test_detector_rejects_invalid_window():
    with pytest.raises(ValueError):
        DetectorConfig(window=timedelta(seconds=0))


def test_detector_rejects_invalid_min_requests():
    with pytest.raises(ValueError):
        DetectorConfig(min_requests=0)


def test_detect_finds_high_error_rate():
    records = []

    for i in range(100):
        status = 500 if i < 20 else 200
        records.append(make_record(i, status_code=status))

    anomalies = detect(records)

    error_anomalies = [
        anomaly for anomaly in anomalies
        if anomaly.anomaly_type == ERROR_RATE
    ]

    assert len(error_anomalies) == 1
    assert error_anomalies[0].observed_value == 0.40
    assert error_anomalies[0].severity == "critical"


def test_detect_finds_latency_anomaly():
    config = DetectorConfig(
        latency_p95_threshold_ms=500,
        min_requests=50,
    )

    records = [
        make_record(i, latency_ms=1000)
        for i in range(60)
    ]

    anomalies = detect(records, config)

    latency_anomalies = [
        anomaly for anomaly in anomalies
        if anomaly.anomaly_type == LATENCY_P95
    ]

    assert len(latency_anomalies) == 1
    assert latency_anomalies[0].observed_value == 1000


def test_detector_ignores_small_sample():
    records = [
        make_record(i, status_code=500)
        for i in range(10)
    ]

    anomalies = detect(records)

    assert anomalies == []


def test_detector_flush_closes_open_episode():
    detector = SlidingWindowDetector()

    for i in range(100):
        status = 500 if i < 20 else 200
        detector.observe(make_record(i, status_code=status))

    anomalies = detector.flush()

    assert any(a.anomaly_type == ERROR_RATE for a in anomalies)


def test_anomaly_severity():
    anomaly = Anomaly(
        anomaly_type=ERROR_RATE,
        service="payment-service",
        endpoint="/api/payments",
        window_start=datetime.now(timezone.utc),
        window_end=datetime.now(timezone.utc),
        observed_value=0.30,
        threshold=0.05,
        request_count=100,
        status_counts={500: 30},
    )

    assert anomaly.severity == "critical"


def test_detector_separates_services():
    records = []

    for i in range(100):
        records.append(
            make_record(
                i,
                status_code=500 if i < 20 else 200,
                service="payment-service",
            )
        )

        records.append(
            make_record(
                i,
                status_code=200,
                service="user-service",
                endpoint="/api/users",
            )
        )

    anomalies = detect(records)

    error_anomalies = [
        a for a in anomalies if a.anomaly_type == ERROR_RATE
    ]

    assert len(error_anomalies) == 1
    assert error_anomalies[0].service == "payment-service"

