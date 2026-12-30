"""Send ONE test email to check the SMTP settings.

    python scripts/send_test_email.py

Works even when ALERTS_ENABLED is off, and does not touch the database.
"""
from __future__ import annotations

import sys
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.alerts import AlertSettings, DeliveryUnknown, NotSent, send_email  # noqa: E402


def main() -> int:
    settings = AlertSettings.from_env()
    if settings.problems():
        print("Missing or invalid variables:", ", ".join(settings.problems()))
        return 1
    message = EmailMessage()
    message["Subject"] = "Log analyzer: test email"
    message["From"] = settings.email
    message["To"] = settings.recipient
    message.set_content("Your email alert settings work.\n")
    try:
        send_email(settings, message)
    except (NotSent, DeliveryUnknown) as exc:
        print("Test email failed:", exc)
        return 1
    print("Test email sent. Check the recipient's inbox and spam folder.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
