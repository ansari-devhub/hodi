"""Clock-skew-safe computed presence status for Hodi agents and devices."""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import StrEnum

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils import timezone

from monitoring.models import Agent, Device


class PresenceStatus(StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class AgentStatus(StrEnum):
    ONLINE = "online"
    SILENT = "silent"
    NEVER_SEEN = "never_seen"


def get_presence_thresholds() -> tuple[timedelta, timedelta]:
    """Return validated (agent_silent_after, device_offline_after) timedeltas."""
    silent_seconds = int(getattr(settings, "AGENT_SILENT_AFTER_SECONDS", 180))
    offline_seconds = int(getattr(settings, "DEVICE_OFFLINE_AFTER_SECONDS", 300))

    if silent_seconds <= 0 or offline_seconds <= 0:
        raise ImproperlyConfigured(
            "AGENT_SILENT_AFTER_SECONDS and DEVICE_OFFLINE_AFTER_SECONDS must be positive."
        )
    if silent_seconds >= offline_seconds:
        raise ImproperlyConfigured(
            "AGENT_SILENT_AFTER_SECONDS must be strictly less than DEVICE_OFFLINE_AFTER_SECONDS "
            "so a silent agent marks devices unknown rather than offline."
        )

    return timedelta(seconds=silent_seconds), timedelta(seconds=offline_seconds)


def compute_agent_status(agent: Agent, *, now: datetime | None = None) -> AgentStatus:
    """Determine whether an agent is actively reporting, silent, or never seen."""
    if agent.last_received_at is None:
        return AgentStatus.NEVER_SEEN

    silent_after, _ = get_presence_thresholds()
    current_time = now if now is not None else timezone.now()
    elapsed = max(timedelta(0), current_time - agent.last_received_at)
    if elapsed > silent_after:
        return AgentStatus.SILENT
    return AgentStatus.ONLINE


def is_agent_silent(agent: Agent, *, now: datetime | None = None) -> bool:
    """Return True if the agent has never reported or exceeded its silence threshold."""
    return compute_agent_status(agent, now=now) != AgentStatus.ONLINE


def compute_device_presence(
    device: Device,
    *,
    agent: Agent | None = None,
    now: datetime | None = None,
) -> PresenceStatus:
    """Compute online/offline/unknown status without assuming identical agent and server clocks."""
    target_agent = agent if agent is not None else device.agent
    current_time = now if now is not None else timezone.now()
    _, offline_after = get_presence_thresholds()

    if is_agent_silent(target_agent, now=current_time):
        return PresenceStatus.UNKNOWN
    if target_agent.last_scanned_at is None or target_agent.last_received_at is None:
        return PresenceStatus.UNKNOWN

    # Compare agent timestamps against agent timestamps and server timestamps against server
    # timestamps so laptop clock drift cannot falsely mark freshly seen devices offline.
    unseen_by_agent = max(timedelta(0), target_agent.last_scanned_at - device.last_seen_at)
    since_last_receipt = max(timedelta(0), current_time - target_agent.last_received_at)
    total_unseen = unseen_by_agent + since_last_receipt

    if total_unseen > offline_after:
        return PresenceStatus.OFFLINE
    return PresenceStatus.ONLINE
