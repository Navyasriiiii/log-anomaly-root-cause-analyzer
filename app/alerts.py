"""Email alerts for HIGH and CRITICAL incidents.

correlation.py saves a "pending" alert in the same transaction as the incident.
AlertDispatcher sends it only after that transaction has committed:

    pending -> sending (committed) -> send the email -> sent

If the app dies while an alert is "sending", nobody knows whether the email
left, so it is never resent automatically. That avoids duplicates, at the price
of possibly missing that one email.
"""
from __future__ import annotations

import os
import smtplib
import ssl
import threading
from contextlib import suppress
from dataclasses import dataclass, field
from email.message import EmailMessage

from sqlalchemy.orm import Session, sessionmaker

from app import database
from app.logging_config import get_logger

logger = get_logger(__name__)

MAX_ATTEMPTS = 5
TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class AlertSettings:
    switched_on: bool = False
    host: str = ""
    port: str = ""
    email: str = ""
    password: str = field(default="", repr=False)  # never printed or logged
    recipient: str = ""

    @classmethod
    def from_env(cls) -> AlertSettings:
        def read(name: str) -> str:
            return os.getenv(name, "").strip()

        return cls(
            switched_on=read("ALERTS_ENABLED").lower() in ("true", "1", "yes"),
            host=read("SMTP_HOST"),
            port=read("SMTP_PORT"),
            email=read("SMTP_EMAIL"),
            password=read("SMTP_APP_PASSWORD"),
            recipient=read("ALERT_RECIPIENT"),
        )

    def problems(self) -> list[str]:
        """Names of missing or invalid variables (never their values)."""
        required = {
            "SMTP_HOST": self.host, "SMTP_PORT": self.port, "SMTP_EMAIL": self.email,
            "SMTP_APP_PASSWORD": self.password, "ALERT_RECIPIENT": self.recipient,
        }
        bad = [name for name, value in required.items() if not value]
        if self.port and not (self.port.isdecimal() and 0 < int(self.port) < 65536):
            bad.append("SMTP_PORT")
        return bad

    @property
    def enabled(self) -> bool:
        return self.switched_on and not self.problems()


class NotSent(Exception):
    """The email definitely did not go out, so it is safe to try again."""

    def __init__(self, reason: str, server_unavailable: bool = False) -> None:
        super().__init__(reason)
        self.server_unavailable = server_unavailable


class DeliveryUnknown(Exception):
    """The connection failed during sending: the email may or may not have gone."""


def _reason(exc: Exception) -> str:
    """Error type and SMTP code only; server messages can contain addresses."""
    code = getattr(exc, "smtp_code", None)
    return f"{type(exc).__name__} {code}" if code else type(exc).__name__


def send_email(settings: AlertSettings, message: EmailMessage) -> None:
    """Send over an encrypted connection. Raises NotSent or DeliveryUnknown."""
    smtp = None
    try:
        try:
            context = ssl.create_default_context()  # verifies the server certificate
            port = int(settings.port)
            if port == 465:
                smtp = smtplib.SMTP_SSL(settings.host, port, timeout=TIMEOUT_SECONDS,
                                        context=context)
            else:
                smtp = smtplib.SMTP(settings.host, port, timeout=TIMEOUT_SECONDS)
                smtp.starttls(context=context)
            smtp.login(settings.email, settings.password)
        except Exception as exc:  # nothing has been sent yet
            raise NotSent(_reason(exc), server_unavailable=True) from exc
        try:
            smtp.send_message(message)
        except (smtplib.SMTPHeloError, smtplib.SMTPSenderRefused,
                smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError) as exc:
            raise NotSent(_reason(exc)) from exc  # the server said no
        except Exception as exc:
            raise DeliveryUnknown(_reason(exc)) from exc
    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:  # a failed goodbye does not undo a sent email
                with suppress(Exception):
                    smtp.close()


def _one_line(text: str) -> str:
    """Log data is untrusted: keep line breaks out of email headers."""
    return " ".join(text.split())[:200]


def build_message(settings: AlertSettings, incident: database.Incident) -> EmailMessage:
    if incident.anomaly_type == "error_rate":
        kind = "5xx error spike"
        peak = f"{incident.observed_value:.2%} (limit {incident.threshold:.0%})"
    else:
        kind = "p95 latency spike"
        peak = f"{incident.observed_value:.0f} ms (limit {incident.threshold:.0f} ms)"
    message = EmailMessage()
    message["Subject"] = _one_line(
        f"[{incident.severity.upper()}] {kind} on {incident.service} {incident.endpoint}")
    message["From"] = settings.email
    message["To"] = settings.recipient
    message["Message-ID"] = f"<{incident.fingerprint}@log-analyzer>"
    message.set_content(
        f"Severity: {incident.severity.upper()}\n"
        f"Type: {kind}\n"
        f"Service: {_one_line(incident.service)}\n"
        f"Endpoint: {_one_line(incident.endpoint)}\n"
        f"Started: {incident.window_start:%Y-%m-%d %H:%M:%S} UTC\n"
        f"Last seen: {incident.window_end:%Y-%m-%d %H:%M:%S} UTC\n"
        f"Peak: {peak}\n"
        f"Requests in that window: {incident.request_count}\n\n"
        f"Likely cause:\n{incident.root_cause}\n\n"
        f"Runbook:\n{incident.runbook}\n"
    )
    return message


class AlertDispatcher:
    """Send the alerts that are waiting. Never raises into the caller."""

    def __init__(self, factory: sessionmaker[Session], settings: AlertSettings) -> None:
        self.factory = factory
        self.settings = settings
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    def dispatch(self) -> None:
        if not self.enabled:
            return
        try:
            with self._lock:
                self._send_pending()
        except Exception:
            logger.exception("alert_dispatch_failed")

    def _send_pending(self) -> None:
        with database.session_scope(self.factory) as session:
            for fingerprint in database.alerts_with_status(session, "sending"):
                logger.warning("alert_delivery_unconfirmed",
                               extra={"fingerprint": fingerprint})
            waiting = database.pending_alert_ids(session)

        for alert_id in waiting:
            # Commit "sending" BEFORE contacting the server.
            with database.session_scope(self.factory) as session:
                claimed = database.claim_alert(session, alert_id)
                if claimed is None:
                    continue  # another process took it
                alert, incident = claimed
                if incident is None:
                    alert.status = "skipped"
                    continue
                message = build_message(self.settings, incident)
                details = {"incident_id": incident.id, "severity": incident.severity,
                           "attempt": alert.attempts}
                attempts = alert.attempts

            try:
                send_email(self.settings, message)
            except NotSent as exc:
                status = "failed" if attempts >= MAX_ATTEMPTS else "pending"
                self._finish(alert_id, status, str(exc))
                logger.error("alert_email_failed",
                             extra={**details, "reason": str(exc), "status": status})
                if exc.server_unavailable:
                    return  # try the rest at the next ingestion
            except DeliveryUnknown as exc:
                self._finish(alert_id, "unknown", str(exc))
                logger.error("alert_delivery_unknown", extra={**details, "reason": str(exc)})
            else:
                self._finish(alert_id, "sent", None)
                logger.info("alert_email_sent", extra=details)

    def _finish(self, alert_id: int, status: str, error: str | None) -> None:
        with database.session_scope(self.factory) as session:
            database.finish_alert(session, alert_id, status, error)
