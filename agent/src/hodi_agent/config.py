"""Environment-driven configuration for the Hodi scanning agent."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

_LOCAL_HTTP_HOSTS = {"localhost", "127.0.0.1", "::1"}
_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}


class AgentConfigError(ValueError):
    """Raised when required agent configuration is missing or invalid."""


@dataclass(frozen=True)
class AgentConfig:
    api_url: str
    api_key: str
    scan_interval_seconds: int = 60
    http_timeout_seconds: float = 10.0
    max_retries: int = 3
    ping_sweep: bool = True
    allowed_ssid: str | None = None
    subnet: ipaddress.IPv4Network | None = None
    max_subnet_hosts: int = 256


def parse_dotenv_file(path: Path) -> dict[str, str]:
    """Minimal zero-dependency .env parser (KEY=VALUE lines, ignores comments)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def _parse_bool(raw: str | None, *, name: str, default: bool) -> bool:
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in _TRUE_VALUES:
        return True
    if lowered in _FALSE_VALUES:
        return False
    raise AgentConfigError(f"{name} must be a boolean value, got {raw!r}.")


def _parse_int(raw: str | None, *, name: str, default: int, minimum: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise AgentConfigError(f"{name} must be an integer, got {raw!r}.") from exc
    if value < minimum:
        raise AgentConfigError(f"{name} must be >= {minimum}, got {value}.")
    return value


def _parse_float(raw: str | None, *, name: str, default: float, minimum: float) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise AgentConfigError(f"{name} must be a number, got {raw!r}.") from exc
    if value < minimum:
        raise AgentConfigError(f"{name} must be >= {minimum}, got {value}.")
    return value


def load_agent_config(
    env: Mapping[str, str] | None = None,
    *,
    env_file: Path | None = None,
) -> AgentConfig:
    """Load and validate agent config from OS env vars with optional .env fallback."""
    merged: dict[str, str] = {}
    if env_file is not None:
        merged.update(parse_dotenv_file(env_file))
    merged.update(os.environ if env is None else env)

    raw_url = (merged.get("HODI_API_URL") or "").strip().rstrip("/")
    if not raw_url:
        raise AgentConfigError("HODI_API_URL must be set.")
    parsed = urlparse(raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AgentConfigError(f"HODI_API_URL must be a valid http/https URL, got {raw_url!r}.")
    if parsed.scheme == "http" and parsed.hostname.lower() not in _LOCAL_HTTP_HOSTS:
        raise AgentConfigError(
            "HODI_API_URL must use https:// outside localhost / 127.0.0.1."
        )

    api_key = (merged.get("HODI_API_KEY") or "").strip()
    if not api_key:
        raise AgentConfigError("HODI_API_KEY must be set.")
    if not api_key.startswith("hodi_"):
        raise AgentConfigError("HODI_API_KEY must start with 'hodi_'.")

    scan_interval = _parse_int(
        merged.get("HODI_SCAN_INTERVAL_SECONDS"),
        name="HODI_SCAN_INTERVAL_SECONDS",
        default=60,
        minimum=10,
    )
    http_timeout = _parse_float(
        merged.get("HODI_HTTP_TIMEOUT_SECONDS"),
        name="HODI_HTTP_TIMEOUT_SECONDS",
        default=10.0,
        minimum=1.0,
    )
    max_retries = _parse_int(
        merged.get("HODI_MAX_RETRIES"),
        name="HODI_MAX_RETRIES",
        default=3,
        minimum=0,
    )
    ping_sweep = _parse_bool(
        merged.get("HODI_PING_SWEEP"),
        name="HODI_PING_SWEEP",
        default=True,
    )
    max_subnet_hosts = _parse_int(
        merged.get("HODI_MAX_SUBNET_HOSTS"),
        name="HODI_MAX_SUBNET_HOSTS",
        default=256,
        minimum=2,
    )

    allowed_ssid = (merged.get("HODI_ALLOWED_SSID") or "").strip() or None

    raw_subnet = (merged.get("HODI_SUBNET") or "").strip()
    subnet: ipaddress.IPv4Network | None = None
    if raw_subnet:
        try:
            subnet = ipaddress.IPv4Network(raw_subnet, strict=False)
        except ValueError as exc:
            raise AgentConfigError(f"HODI_SUBNET is invalid: {raw_subnet!r}.") from exc

    return AgentConfig(
        api_url=raw_url,
        api_key=api_key,
        scan_interval_seconds=scan_interval,
        http_timeout_seconds=http_timeout,
        max_retries=max_retries,
        ping_sweep=ping_sweep,
        allowed_ssid=allowed_ssid,
        subnet=subnet,
        max_subnet_hosts=max_subnet_hosts,
    )
