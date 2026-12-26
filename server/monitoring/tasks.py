"""Celery tasks for asynchronous, retryable alert delivery."""

from __future__ import annotations

import logging
import uuid

from celery import shared_task
from django.utils import timezone
from kombu.exceptions import KombuError

from monitoring.models import Alert
from monitoring.notifications import (
    AlertConfigurationError,
    AlertDeliveryError,
    send_alert_notification,
)

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 1000


def _truncate_error(exc: Exception) -> str:
    return str(exc)[:MAX_ERROR_LENGTH]


def enqueue_alert_delivery(alert_id: uuid.UUID) -> None:
    """Safely enqueue alert delivery without breaking scan ingestion if Redis is unavailable."""
    try:
        deliver_alert.delay(str(alert_id))
    except (KombuError, OSError):
        logger.exception(
            "Failed to enqueue alert %s because the Celery broker is unavailable; "
            "alert remains pending in PostgreSQL.",
            alert_id,
        )


@shared_task(bind=True, max_retries=3)
def deliver_alert(self, alert_id: str) -> str:
    """Deliver a single alert notification idempotently with exponential retry on failure."""
    alert = (
        Alert.objects.select_related("agent", "device", "triggered_by_scan")
        .filter(pk=alert_id)
        .first()
    )
    if alert is None:
        logger.warning("Skipping delivery: alert %s no longer exists.", alert_id)
        return "missing"

    if alert.delivery_status == Alert.DeliveryStatus.SENT:
        return "already_sent"

    try:
        send_alert_notification(alert)
    except AlertConfigurationError as exc:
        logger.error("Permanent alert configuration error for alert %s: %s", alert_id, exc)
        alert.delivery_status = Alert.DeliveryStatus.FAILED
        alert.last_error = _truncate_error(exc)
        alert.save(update_fields=["delivery_status", "last_error"])
        return "failed"
    except AlertDeliveryError as exc:
        alert.last_error = _truncate_error(exc)
        if self.request.retries >= self.max_retries:
            logger.error(
                "Alert %s failed permanently after %d retries: %s",
                alert_id,
                self.max_retries,
                exc,
            )
            alert.delivery_status = Alert.DeliveryStatus.FAILED
            alert.save(update_fields=["delivery_status", "last_error"])
            return "failed"

        alert.save(update_fields=["last_error"])
        countdown = 10 * (2**self.request.retries)
        raise self.retry(exc=exc, countdown=countdown) from exc

    alert.delivery_status = Alert.DeliveryStatus.SENT
    alert.delivered_at = timezone.now()
    alert.last_error = ""
    alert.save(update_fields=["delivery_status", "delivered_at", "last_error"])
    return "sent"
