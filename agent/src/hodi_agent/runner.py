"""Scan loop orchestration for the Hodi agent."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

import httpx

from hodi_agent.client import (
    AgentAuthError,
    AgentDeliveryError,
    AgentRequestError,
    build_scan_payload,
    post_scan,
)
from hodi_agent.config import AgentConfig
from hodi_agent.scanner import DiscoveredDevice, get_connected_wifi_ssid, scan_lan

logger = logging.getLogger(__name__)


def run_once(
    config: AgentConfig,
    *,
    client: httpx.Client | None = None,
    ssid_fn: Callable[[], str | None] = get_connected_wifi_ssid,
    scan_fn: Callable[..., list[DiscoveredDevice]] = scan_lan,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any] | None:
    """Execute one SSID-guarded LAN scan and report results to Hodi."""
    if config.allowed_ssid is not None:
        current_ssid = ssid_fn()
        if current_ssid != config.allowed_ssid:
            logger.warning(
                "Skipping scan: connected SSID %r does not match HODI_ALLOWED_SSID %r.",
                current_ssid,
                config.allowed_ssid,
            )
            return None

    devices = scan_fn(
        subnet=config.subnet,
        ping_sweep=config.ping_sweep,
        max_subnet_hosts=config.max_subnet_hosts,
    )
    payload = build_scan_payload(devices)

    if client is not None:
        result = post_scan(client=client, config=config, payload=payload, sleep_fn=sleep_fn)
    else:
        with httpx.Client() as owned_client:
            result = post_scan(
                client=owned_client,
                config=config,
                payload=payload,
                sleep_fn=sleep_fn,
            )

    logger.info(
        "Scan %s -> status=%s devices=%s new=%s alerts=%s baseline=%s",
        payload["scan_id"],
        result.get("status"),
        result.get("devices_processed"),
        result.get("new_devices"),
        result.get("alerts_created"),
        result.get("was_baseline"),
    )
    return result


def run_forever(config: AgentConfig) -> None:
    """Continuously run scans on a drift-compensated cadence until interrupted."""
    logger.info(
        "Starting Hodi agent -> %s (interval=%ds, allowed_ssid=%r)",
        config.api_url,
        config.scan_interval_seconds,
        config.allowed_ssid,
    )
    with httpx.Client() as client:
        while True:
            started = time.monotonic()
            try:
                run_once(config, client=client)
            except AgentAuthError:
                logger.exception("Fatal authentication error — stopping agent.")
                raise
            except (AgentDeliveryError, AgentRequestError, OSError) as exc:
                logger.error("Scan cycle failed (will retry on next interval): %s", exc)

            elapsed = time.monotonic() - started
            remaining = max(0.0, config.scan_interval_seconds - elapsed)
            if remaining > 0:
                time.sleep(remaining)
