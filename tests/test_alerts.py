"""Email alerts. A fake SMTP server is always used: nothing is really sent."""
import importlib.util
import smtplib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from app import alerts, database
from app.alerts import MAX_ATTEMPTS, AlertDispatcher, AlertSettings
from app.correlation import correlate
from app.detector import DetectorConfig
from app.main import Settings, create_app
from app.parser import LogRecord

START = datetime(2026, 12, 23, tzinfo=timezone.utc)
SETTINGS = AlertSettings(True, "smtp.invalid", "587", "from@example.com",
                         "secret-app-password", "to@example.com")


class FakeSMTP:
    sent: list = []
    connections = 0
    fail_connect = None
    fail_send = None

    def __init__(self, *args, **kwargs):
        type(self).connections += 1
        if self.fail_connect:
            raise self.fail_connect

    def starttls(self, **kwargs): pass
    def login(self, *args): pass
    def quit(self): pass
    def close(self): pass

    def send_message(self, message):
        if self.fail_send:
            raise self.fail_send
        self.sent.append(message)


@pytest.fixture(autouse=True)
def smtp(monkeypatch):
    class Server(FakeSMTP):
        sent = []

    monkeypatch.setattr(smtplib, "SMTP", Server)
    monkeypatch.setattr(smtplib, "SMTP_SSL", Server)
    return Server


@pytest.fixture
def factory(tmp_path):
    engine = database.build_engine(f"sqlite:///{tmp_path / 'alerts.db'}")
    database.init_db(engine)
    yield database.build_session_factory(engine)
    engine.dispose()


def traffic(errors, total=1000, first=0):
    """Requests 0.1 s apart with the errors last, so the peak is errors/total."""
    return [LogRecord(START + timedelta(seconds=(first + i) * 0.1), "payment-service",
                      "GET", "/api/payments", 500 if i >= total - errors else 200, 100.0)
            for i in range(total)]


def ingest(factory, records, offset=0, enabled=True):
    with database.session_scope(factory) as session:
        database.insert_events(
            session, [r.to_row("test", i) for i, r in enumerate(records, offset)])
        correlate(session, records[0].timestamp, records[-1].timestamp,
                  DetectorConfig(), queue_alerts=enabled)


def statuses(factory):
    with database.session_scope(factory) as session:
        rows = session.scalars(
            select(database.IncidentAlert).order_by(database.IncidentAlert.id))
        return [row.status for row in rows]


def dispatch(factory):
    AlertDispatcher(factory, SETTINGS).dispatch()


@pytest.mark.parametrize("errors, severity", [(150, "HIGH"), (300, "CRITICAL")])
def test_high_and_critical_send_one_email(factory, smtp, errors, severity):
    ingest(factory, traffic(errors))
    dispatch(factory)

    [message] = smtp.sent
    assert message["Subject"].startswith(f"[{severity}] 5xx error spike")
    assert message["To"] == "to@example.com"
    body = message.get_content()
    for text in ("payment-service", "/api/payments", "2026-12-23", "Likely cause", "Runbook"):
        assert text in body
    assert statuses(factory) == ["sent"]


@pytest.mark.parametrize("errors", [60, 80])  # low, medium
def test_low_and_medium_send_nothing(factory, smtp, errors):
    ingest(factory, traffic(errors))
    dispatch(factory)

    assert smtp.sent == [] and statuses(factory) == []


def test_no_duplicate_after_repeat_or_restart(factory, smtp):
    records = traffic(150)
    ingest(factory, records)
    dispatch(factory)
    ingest(factory, records)  # the same data again
    dispatch(factory)  # a new dispatcher, as after a restart

    assert len(smtp.sent) == 1


def test_one_email_when_high_becomes_critical(factory, smtp):
    ingest(factory, traffic(150))
    dispatch(factory)
    ingest(factory, traffic(500, total=500, first=1000), offset=1000)
    dispatch(factory)

    with database.session_scope(factory) as session:
        assert database.list_incidents(session)[0].severity == "critical"
    assert len(smtp.sent) == 1


def test_medium_rising_to_high_is_alerted(factory, smtp):
    ingest(factory, traffic(80))
    ingest(factory, traffic(100, total=100, first=1000), offset=1000)
    dispatch(factory)

    assert len(smtp.sent) == 1


def test_incidents_found_while_off_are_never_emailed(factory, smtp):
    ingest(factory, traffic(150), enabled=False)
    ingest(factory, traffic(500, total=500, first=1000), offset=1000)  # gets worse
    dispatch(factory)

    assert smtp.sent == [] and statuses(factory) == []


def test_unavailable_server_is_retried_then_gives_up(factory, smtp, caplog):
    smtp.fail_connect = OSError("network down")
    ingest(factory, traffic(150))
    for _ in range(MAX_ATTEMPTS + 2):
        dispatch(factory)  # never raises

    assert smtp.connections == MAX_ATTEMPTS
    assert statuses(factory) == ["failed"]
    assert "alert_email_failed" in caplog.messages
    assert "secret-app-password" not in caplog.text


def test_retry_succeeds_and_is_logged(factory, smtp, caplog):
    caplog.set_level("INFO")
    smtp.fail_send = smtplib.SMTPDataError(451, b"try later")  # server said no
    ingest(factory, traffic(150))
    dispatch(factory)
    assert statuses(factory) == ["pending"]

    smtp.fail_send = None
    dispatch(factory)

    assert len(smtp.sent) == 1 and statuses(factory) == ["sent"]
    assert "alert_email_sent" in caplog.messages


def test_connection_lost_while_sending_is_not_retried(factory, smtp):
    smtp.fail_send = smtplib.SMTPServerDisconnected("gone")
    ingest(factory, traffic(150))
    dispatch(factory)
    smtp.fail_send = None
    dispatch(factory)

    assert smtp.sent == [] and statuses(factory) == ["unknown"]


def test_crash_after_sending_does_not_resend(factory, smtp, monkeypatch, caplog):
    def crash(*args):
        raise SystemExit("process killed")

    ingest(factory, traffic(150))
    with monkeypatch.context() as patch:
        patch.setattr(AlertDispatcher, "_finish", crash)
        with pytest.raises(SystemExit):
            dispatch(factory)
    dispatch(factory)  # restart

    assert len(smtp.sent) == 1 and statuses(factory) == ["sending"]
    assert "alert_delivery_unconfirmed" in caplog.messages


def test_rollback_leaves_no_alert_and_sends_nothing(factory, smtp):
    records = traffic(150)
    with pytest.raises(RuntimeError):
        with database.session_scope(factory) as session:
            database.insert_events(
                session, [r.to_row("test", i) for i, r in enumerate(records)])
            correlate(session, START, records[-1].timestamp, DetectorConfig(),
                      queue_alerts=True)
            assert database.pending_alert_ids(session)  # queued, not committed
            raise RuntimeError("failure before commit")
    dispatch(factory)

    assert smtp.sent == [] and statuses(factory) == []


@pytest.mark.parametrize("before, after", [
    (("sent", None), ["sent"]),
    ((None, "sent"), ["sent"]),
    (("pending", "sent"), ["skipped", "sent"]),
    (("sent", "sent"), ["sent", "sent"]),
    (("sending", "pending"), ["sending", "skipped"]),
    (("unknown", "pending"), ["unknown", "skipped"]),
    (("pending", "pending"), ["pending", "skipped"]),
    ((None, "pending"), ["pending"]),
])
def test_merging_keeps_history_and_allows_one_email(factory, before, after):
    with database.session_scope(factory) as session:
        for name, status in zip("ab", before):
            if status:
                session.add(database.IncidentAlert(fingerprint=name, status=status))
        session.flush()
        database.merge_alerts(session, "a", ["b"])
        database.queue_alert(session, "a")  # must not add a second alert

    assert statuses(factory) == after


@pytest.mark.parametrize("already_sent", [True, False])
def test_late_data_merging_two_incidents(factory, smtp, already_sent):
    records = traffic(1000, total=1000)
    with database.session_scope(factory) as session:
        for name, second in (("first", 0), ("second", 60)):
            when = START + timedelta(seconds=second)
            session.add(database.Incident(
                fingerprint=name, anomaly_type="error_rate", severity="high",
                service="payment-service", endpoint="/api/payments",
                window_start=when, window_end=when + timedelta(seconds=10),
                observed_value=0.2, threshold=0.05, request_count=100,
                root_cause="x", runbook="1. x"))
        session.add(database.IncidentAlert(
            fingerprint="second", status="sent" if already_sent else "pending"))

    ingest(factory, records)  # one long outage that covers both
    dispatch(factory)

    with database.session_scope(factory) as session:
        [incident] = database.list_incidents(session)
        [alert] = session.scalars(select(database.IncidentAlert))
        assert incident.fingerprint == "first"
        assert (alert.fingerprint, alert.merged_into) == ("second", "first")
    assert len(smtp.sent) == (0 if already_sent else 1)
    assert statuses(factory) == ["sent"]


def test_table_is_added_to_an_existing_database(tmp_path):
    engine = database.build_engine(f"sqlite:///{tmp_path / 'old.db'}")
    database.Base.metadata.create_all(
        engine, tables=[database.Incident.__table__, database.LogEvent.__table__])
    database.init_db(engine)

    assert inspect(engine).has_table("incident_alerts")
    engine.dispose()


def write_log(folder):
    lines = []
    for i, record in enumerate(traffic(150)):
        when = record.timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
        lines.append(f'10.0.0.1 - - [{when}] "GET /api/payments HTTP/1.1" '
                     f'{record.status_code} 1 "-" "t" rt=0.1 request_id={i}\n')
    (folder / "access.log").write_text("".join(lines), encoding="utf-8")


@pytest.mark.parametrize("server_down", [False, True])
def test_app_ingestion_and_restart(tmp_path, smtp, server_down):
    if server_down:
        smtp.fail_connect = OSError("down")
    write_log(tmp_path)
    settings = Settings(f"sqlite:///{tmp_path / 'app.db'}", tmp_path, None, "", 0, SETTINGS)

    for _ in range(2):  # two separate application starts
        with TestClient(create_app(settings)) as client:
            assert client.post("/ingest").json()["failed_files"] == 0
            assert client.get("/metrics/severity").json()["high"] == 1
            assert client.get("/dashboard").status_code == 200

    assert len(smtp.sent) == (0 if server_down else 1)


def test_settings_from_environment(monkeypatch):
    values = {"ALERTS_ENABLED": "true", "SMTP_HOST": "h", "SMTP_PORT": "587",
              "SMTP_EMAIL": "a@b.c", "SMTP_APP_PASSWORD": "pw", "ALERT_RECIPIENT": "d@e.f"}
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    assert Settings.from_env().alerts.enabled
    assert "pw" not in repr(Settings.from_env().alerts).split("recipient")[0]
    assert not Settings("sqlite://", Path("."), None, "", 0).alerts.enabled  # tests: off
    monkeypatch.setenv("SMTP_PORT", "abc")
    assert not Settings.from_env().alerts.enabled
    assert Settings.from_env().alerts.problems() == ["SMTP_PORT"]


def test_test_email_script(monkeypatch, smtp, capsys):
    path = Path(__file__).parents[1] / "scripts" / "send_test_email.py"
    spec = importlib.util.spec_from_file_location("send_test_email", path)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)

    monkeypatch.setattr(AlertSettings, "from_env", classmethod(lambda cls: AlertSettings()))
    assert script.main() == 1
    monkeypatch.setattr(AlertSettings, "from_env", classmethod(lambda cls: SETTINGS))
    assert script.main() == 0
    assert len(smtp.sent) == 1
    assert "secret-app-password" not in capsys.readouterr().out
    assert alerts.smtplib.SMTP is smtp  # the fake was in place throughout
