"""Pluggable alert delivery backends (log, webhook, email)."""

from __future__ import annotations

import json
import logging
import smtplib
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from django.conf import settings
from django.core.mail import send_mail

from monitoring.models import Alert

logger = logging.getLogger(__name__)


class AlertConfigurationError(Exception):
    """Permanent misconfiguration — do not retry."""


class AlertDeliveryError(Exception):
    """Transient delivery failure — safe to retry with backoff."""


def build_alert_payload(alert: Alert) -> dict[str, Any]:
    """Build a structured notification payload for an Alert."""
    return {
        "alert_id": str(alert.id),
        "alert_type": alert.alert_type,
        "agent": alert.agent.name,
        "mac": alert.device.mac,
        "ip": alert.device.last_ip,
        "first_seen_at": alert.device.first_seen_at.isoformat(),
        "created_at": alert.created_at.isoformat(),
    }


def _send_log(alert: Alert) -> None:
    payload = build_alert_payload(alert)
    logger.warning(
        "HODI ALERT [%s] agent=%s mac=%s ip=%s alert_id=%s",
        payload["alert_type"],
        payload["agent"],
        payload["mac"],
        payload["ip"],
        payload["alert_id"],
    )


def _send_webhook(alert: Alert) -> None:
    url = str(getattr(settings, "ALERT_WEBHOOK_URL", "") or "").strip()
    if not url:
        raise AlertConfigurationError("ALERT_WEBHOOK_URL must be set when ALERT_BACKEND='webhook'.")

    parsed = urllib.parse.urlparse(url)
    allowed_schemes = {"https", "http"} if settings.DEBUG else {"https"}
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise AlertConfigurationError(
            f"ALERT_WEBHOOK_URL must be a valid {'http/https' if settings.DEBUG else 'https'} URL."
        )

    timeout = float(getattr(settings, "ALERT_WEBHOOK_TIMEOUT_SECONDS", 5.0))
    body = json.dumps(build_alert_payload(alert)).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Hodi/0.1",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            status_code = getattr(response, "status", response.getcode())
            if status_code < 200 or status_code >= 300:
                raise AlertDeliveryError(f"Webhook returned HTTP {status_code}.")
    except urllib.error.HTTPError as exc:
        raise AlertDeliveryError(f"Webhook returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AlertDeliveryError(f"Webhook request failed: {exc}") from exc


def _send_email(alert: Alert) -> None:
    recipients = [
        addr.strip()
        for addr in (getattr(settings, "ALERT_EMAIL_TO", None) or [])
        if addr and addr.strip()
    ]
    if not recipients:
        raise AlertConfigurationError("ALERT_EMAIL_TO must be set when ALERT_BACKEND='email'.")

    payload = build_alert_payload(alert)
    subject = f"[Hodi] Unknown device on {payload['agent']}: {payload['mac']}"
    message = (
        "Hodi detected an unknown device on your Wi-Fi network.\n\n"
        f"Agent: {payload['agent']}\n"
        f"MAC: {payload['mac']}\n"
        f"IP: {payload['ip']}\n"
        f"First seen (UTC): {payload['first_seen_at']}\n"
        f"Alert ID: {payload['alert_id']}\n"
    )
    from_email = getattr(settings, "DEFAULT_FROM_EMAIL", "hodi@localhost")

    try:
        sent_count = send_mail(
            subject=subject,
            message=message,
            from_email=from_email,
            recipient_list=recipients,
            fail_silently=False,
        )
    except (smtplib.SMTPException, OSError) as exc:
        raise AlertDeliveryError(f"Email delivery failed: {exc}") from exc

    if sent_count < 1:
        raise AlertDeliveryError("Email backend accepted 0 messages.")


def send_alert_notification(alert: Alert) -> None:
    """Dispatch an alert notification using the configured ALERT_BACKEND."""
    backend = str(getattr(settings, "ALERT_BACKEND", "log") or "log").strip().lower()
    if backend == "log":
        _send_log(alert)
    elif backend == "webhook":
        _send_webhook(alert)
    elif backend == "email":
        _send_email(alert)
    else:
        raise AlertConfigurationError(f"Unsupported ALERT_BACKEND: {backend!r}.")
