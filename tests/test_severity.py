"""Severity boundaries, the percentage and p95 maths behind them, and the API."""
import math
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import database
from app.correlation import correlate
from app.detector import (ERROR_RATE, LATENCY_P95, DetectorConfig, _Window, detect)
from app.main import Settings, create_app
from app.parser import LogRecord
from app.severity import SeverityRules

START = datetime(2026, 12, 23, tzinfo=timezone.utc)


def record(index, status=200, latency=100.0, spacing=0.1):
    return LogRecord(START + timedelta(seconds=index * spacing), "payment-service",
                     "GET", "/api/payments", status, latency)


def traffic(total, errors):
    """Errors arrive last, so the final error rate is also the peak."""
    return [record(i, status=500 if i >= total - errors else 200) for i in range(total)]


@pytest.mark.parametrize("percent, expected", [
    (5.01, "low"), (7.49, "low"), (7.5, "medium"), (9.99, "medium"),
    (10, "high"), (24.99, "high"), (25, "critical"), (100, "critical"),
])
def test_error_rate_boundaries(percent, expected):
    assert SeverityRules().for_error_rate(percent / 100) == expected


@pytest.mark.parametrize("p95, expected", [
    (500.1, "low"), (749.9, "low"), (750, "medium"), (999.9, "medium"),
    (1000, "high"), (1999.9, "high"), (2000, "critical"), (60000, "critical"),
])
def test_latency_boundaries(p95, expected):
    assert SeverityRules().for_latency(p95, 500) == expected


@pytest.mark.parametrize("errors, expected", [
    (51, "low"), (74, "low"), (75, "medium"), (99, "medium"),
    (100, "high"), (249, "high"), (250, "critical"), (1000, "critical"),
])
def test_error_percentage_from_real_counts(errors, expected):
    [anomaly] = detect(traffic(1000, errors))

    assert anomaly.observed_value == errors / 1000
    assert anomaly.severity == expected


@pytest.mark.parametrize("latency, expected", [
    (501, "low"), (750, "medium"), (1000, "high"), (2000, "critical"),
])
def test_latency_severity_from_records(latency, expected):
    [anomaly] = detect([record(i, latency=latency) for i in range(60)])

    assert anomaly.anomaly_type == LATENCY_P95
    assert anomaly.severity == expected


def test_exactly_at_a_detector_limit_is_not_an_incident():
    assert detect(traffic(1000, 50)) == []  # exactly 5%
    assert detect([record(i, latency=500) for i in range(60)]) == []


def test_minimum_requests_and_errors():
    assert detect(traffic(49, 49)) == []  # 49 requests: too few to judge
    assert [a.anomaly_type for a in detect(traffic(50, 5))] == [ERROR_RATE]
    assert detect(traffic(50, 4)) == []  # 8% errors, but only 4 of them


@pytest.mark.parametrize("size", [1, 2, 19, 20, 21, 50, 99, 100, 101, 1000])
def test_p95_is_nearest_rank_in_detector_and_sql(size, tmp_path):
    latencies = [float(n) for n in range(size, 0, -1)]  # 1..size, unsorted
    expected = float(math.ceil(size * 95 / 100))

    window = _Window()
    for i, value in enumerate(latencies):
        window.add(record(i, latency=value), START)
    assert window.p95() == expected

    engine = database.build_engine(f"sqlite:///{tmp_path / 'p95.db'}")
    database.init_db(engine)
    with database.session_scope(database.build_session_factory(engine)) as session:
        database.insert_events(session, [
            record(i, latency=value).to_row("test", i)
            for i, value in enumerate(latencies)])
        assert database.endpoint_summary(session)[0]["p95_latency_ms"] == expected
    engine.dispose()


def test_sql_error_percentage(tmp_path):
    engine = database.build_engine(f"sqlite:///{tmp_path / 'rate.db'}")
    database.init_db(engine)
    with database.session_scope(database.build_session_factory(engine)) as session:
        database.insert_events(
            session, [r.to_row("test", i) for i, r in enumerate(traffic(80, 6))])
        assert database.endpoint_summary(session)[0]["error_rate_pct"] == 7.5
    engine.dispose()


def test_rules_can_be_changed_with_environment_variables(monkeypatch):
    monkeypatch.setenv("SEVERITY_ERROR_CRITICAL_PCT", "15")

    [anomaly] = detect(traffic(100, 20), DetectorConfig())

    assert anomaly.severity == "critical"  # "high" with the defaults


@pytest.mark.parametrize("name, value", [
    ("SEVERITY_ERROR_HIGH_PCT", "abc"),
    ("SEVERITY_ERROR_HIGH_PCT", "nan"),
    ("SEVERITY_ERROR_MEDIUM_PCT", "30"),  # above high
    ("SEVERITY_ERROR_CRITICAL_PCT", "101"),
    ("SEVERITY_LATENCY_MEDIUM_MULTIPLE", "0.5"),
    ("SEVERITY_LATENCY_CRITICAL_MULTIPLE", "inf"),
])
def test_invalid_settings_are_rejected(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(ValueError):
        DetectorConfig()


def test_stored_severity_changes_only_when_the_incident_gets_worse(tmp_path):
    engine = database.build_engine(f"sqlite:///{tmp_path / 'history.db'}")
    database.init_db(engine)
    factory = database.build_session_factory(engine)
    events = traffic(100, 6)  # 6% errors: "low" under the new rules
    last = events[-1].timestamp
    with database.session_scope(factory) as session:
        database.insert_events(session, [r.to_row("test", i) for i, r in enumerate(events)])
        correlate(session, START, last, DetectorConfig())
    with database.session_scope(factory) as session:
        [incident] = database.list_incidents(session)
        incident.severity = "medium"  # as saved by the old version
    with database.session_scope(factory) as session:
        correlate(session, START, last, DetectorConfig())  # same peak again
        assert database.list_incidents(session)[0].severity == "medium"

    worse = [record(i, status=500) for i in range(100, 130)]
    with database.session_scope(factory) as session:
        database.insert_events(
            session, [r.to_row("test", i) for i, r in enumerate(worse, 100)])
        correlate(session, worse[0].timestamp, worse[-1].timestamp, DetectorConfig())
        [incident] = database.list_incidents(session)
        assert incident.severity == "critical"
    engine.dispose()


@pytest.fixture
def client(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    settings = Settings(f"sqlite:///{tmp_path / 'api.db'}", logs, None, "", 0)
    with TestClient(create_app(settings)) as test_client:
        test_client.logs = logs
        yield test_client


def nginx_line(index, status):
    when = (START + timedelta(seconds=index)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'10.0.0.1 - - [{when}] "GET /api/payments HTTP/1.1" {status} 100 '
            f'"-" "test" rt=0.1000 request_id={index}\n')


def test_empty_database(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/metrics/severity").json() == {
        "low": 0, "medium": 0, "high": 0, "critical": 0}
    assert client.get("/incidents").json() == []
    assert client.get("/metrics/summary").json() == []


def test_ingest_count_and_filter(client):
    lines = [nginx_line(i, 500 if i >= 80 else 200) for i in range(100)]
    lines.insert(10, "-- corrupted line --\n")
    (client.logs / "access.log").write_text("".join(lines), encoding="utf-8")

    report = client.post("/ingest").json()
    client.post("/ingest")  # a second run must not duplicate anything

    assert report["events_added"] == 100
    assert report["files"][0]["malformed"] == 1
    assert client.get("/metrics/severity").json()["high"] == 1
    assert len(client.get("/incidents?severity=high").json()) == 1
    assert client.get("/incidents?severity=low").json() == []
    assert len(client.get("/incidents").json()) == 1
    assert client.get("/incidents?severity=urgent").status_code == 422
    assert client.get("/dashboard").status_code == 200
