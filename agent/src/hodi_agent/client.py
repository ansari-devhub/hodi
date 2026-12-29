"""HTTP client for submitting scans to Hodi with idempotent retries."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

import httpx

from hodi_agent.config import AgentConfig
from hodi_agent.scanner import DiscoveredDevice

logger = logging.getLogger(__name__)


class AgentAuthError(RuntimeError):
    """Raised when the Hodi server rejects the agent API key (401/403)."""


class AgentRequestError(RuntimeError):
    """Raised on non-retryable 4xx client/validation errors."""


class AgentDeliveryError(RuntimeError):
    """Raised when a scan fails after exhausting transient retries."""


def build_scan_payload(
    devices: Iterable[DiscoveredDevice],
    *,
    scan_id: uuid.UUID | None = None,
    scanned_at: datetime | None = None,
) -> dict[str, Any]:
    """Build the v1 scan ingestion JSON payload."""
    ts = scanned_at if scanned_at is not None else datetime.now(UTC)
    return {
        "scan_id": str(scan_id if scan_id is not None else uuid.uuid4()),
        "scanned_at": ts.astimezone(UTC).isoformat(),
        "devices": [{"mac": device.mac, "ip": device.ip} for device in devices],
    }


def post_scan(
    *,
    client: httpx.Client,
    config: AgentConfig,
    payload: dict[str, Any],
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """POST one scan payload, retrying transient network/5xx errors with the same scan_id."""
    url = f"{config.api_url}/api/v1/scans/"
    headers = {
        "Authorization": f"Bearer {config.api_key}",
        "Content-Type": "application/json",
    }

    last_error: Exception | None = None
    total_attempts = config.max_retries + 1

    for attempt in range(total_attempts):
        try:
            response = client.post(
                url,
                json=payload,
                headers=headers,
                timeout=config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            last_error = exc
            if attempt < config.max_retries:
                backoff = float(2**attempt)
                logger.warning(
                    "Scan %s network error (%s); retrying in %.1fs (%d/%d).",
                    payload["scan_id"],
                    exc,
                    backoff,
                    attempt + 1,
                    config.max_retries,
                )
                sleep_fn(backoff)
                continue
            raise AgentDeliveryError(
                f"Failed to submit scan {payload['scan_id']} after {total_attempts} attempts: {exc}"
            ) from exc

        if response.status_code in {200, 201}:
            return response.json()

        if response.status_code in {401, 403}:
            raise AgentAuthError(
                f"Authentication failed (HTTP {response.status_code}); check HODI_API_KEY."
            )

        if 400 <= response.status_code < 500:
            raise AgentRequestError(
                f"Server rejected scan {payload['scan_id']} with HTTP {response.status_code}: "
                f"{response.text[:300]}"
            )

        # 5xx server error -> retryable with same scan_id
        last_error = RuntimeError(f"HTTP {response.status_code}")
        if attempt < config.max_retries:
            backoff = float(2**attempt)
            logger.warning(
                "Scan %s received HTTP %d; retrying in %.1fs (%d/%d).",
                payload["scan_id"],
                response.status_code,
                backoff,
                attempt + 1,
                config.max_retries,
            )
            sleep_fn(backoff)
            continue

        raise AgentDeliveryError(
            f"Server returned HTTP {response.status_code} for scan {payload['scan_id']} "
            f"after {total_attempts} attempts."
        )

    raise AgentDeliveryError(f"Failed to submit scan {payload['scan_id']}: {last_error}")
