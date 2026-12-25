"""Environment-driven configuration loader with fail-fast validation."""

from collections.abc import Mapping
from typing import Any

import environ
from django.core.exceptions import ImproperlyConfigured

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}


def _parse_bool(raw: str | None, *, name: str, default: bool = False) -> bool:
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise ImproperlyConfigured(f"{name} must be a boolean value, got {raw!r}.")


def _parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def load_runtime_config(env: Mapping[str, str]) -> dict[str, Any]:
    """Validate environment variables and return runtime Django settings."""
    debug = _parse_bool(env.get("DJANGO_DEBUG"), name="DJANGO_DEBUG", default=False)

    secret_key = (env.get("DJANGO_SECRET_KEY") or "").strip()
    if not secret_key:
        raise ImproperlyConfigured("DJANGO_SECRET_KEY must be set and non-empty.")
    if not debug and len(secret_key) < 32:
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be at least 32 characters when DJANGO_DEBUG is false."
        )

    allowed_hosts = _parse_csv(env.get("DJANGO_ALLOWED_HOSTS"))
    if not debug:
        if not allowed_hosts:
            raise ImproperlyConfigured(
                "DJANGO_ALLOWED_HOSTS must be set when DJANGO_DEBUG is false."
            )
        if "*" in allowed_hosts:
            raise ImproperlyConfigured(
                "DJANGO_ALLOWED_HOSTS must not contain '*' when DJANGO_DEBUG is false."
            )
    elif not allowed_hosts:
        allowed_hosts = ["localhost", "127.0.0.1"]

    database_url = (env.get("DATABASE_URL") or "").strip()
    if not database_url:
        raise ImproperlyConfigured("DATABASE_URL must be set.")
    db_config = environ.Env.db_url_config(database_url)
    if not debug and "postgresql" not in db_config.get("ENGINE", ""):
        raise ImproperlyConfigured(
            "PostgreSQL is required for DATABASE_URL when DJANGO_DEBUG is false."
        )

    celery_broker_url = (
        env.get("CELERY_BROKER_URL") or env.get("REDIS_URL") or ""
    ).strip()
    if not celery_broker_url:
        if debug:
            celery_broker_url = "redis://localhost:6379/0"
        else:
            raise ImproperlyConfigured(
                "CELERY_BROKER_URL (or REDIS_URL) must be set when DJANGO_DEBUG is false."
            )

    return {
        "DEBUG": debug,
        "SECRET_KEY": secret_key,
        "ALLOWED_HOSTS": allowed_hosts,
        "DATABASES": {"default": db_config},
        "CELERY_BROKER_URL": celery_broker_url,
        "SECURE_SSL_REDIRECT": not debug,
        "SESSION_COOKIE_SECURE": not debug,
        "CSRF_COOKIE_SECURE": not debug,
        "SECURE_HSTS_SECONDS": 0 if debug else 31536000,
        "SECURE_HSTS_INCLUDE_SUBDOMAINS": not debug,
        "SECURE_HSTS_PRELOAD": not debug,
        "SECURE_PROXY_SSL_HEADER": None if debug else ("HTTP_X_FORWARDED_PROTO", "https"),
        "SECURE_CONTENT_TYPE_NOSNIFF": True,
        "X_FRAME_OPTIONS": "DENY",
    }
