"""Environment-driven configuration loader using python-decouple and dj-database-url."""

from pathlib import Path
from typing import Any

import dj_database_url
from decouple import Config, Csv, RepositoryEmpty, RepositoryEnv, UndefinedValueError
from django.core.exceptions import ImproperlyConfigured


def build_decouple_config(env_file: Path | None = None) -> Config:
    """Create a decouple Config backed by .env when present (OS env always wins)."""
    if env_file is not None and env_file.is_file():
        return Config(RepositoryEnv(str(env_file)))
    return Config(RepositoryEmpty())


def load_runtime_config(config: Config) -> dict[str, Any]:
    """Validate environment variables via python-decouple and return Django settings."""
    try:
        debug = config("DJANGO_DEBUG", default=False, cast=bool)
    except ValueError as exc:
        raise ImproperlyConfigured(f"DJANGO_DEBUG must be a boolean value: {exc}") from exc

    secret_key = config("DJANGO_SECRET_KEY", default="").strip()
    if not secret_key:
        raise ImproperlyConfigured("DJANGO_SECRET_KEY must be set and non-empty.")
    if not debug and len(secret_key) < 32:
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be at least 32 characters when DJANGO_DEBUG is false."
        )

    allowed_hosts = [
        host
        for host in config("DJANGO_ALLOWED_HOSTS", default="", cast=Csv())
        if host
    ]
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

    try:
        database_url = config("DATABASE_URL").strip()
    except UndefinedValueError as exc:
        raise ImproperlyConfigured("DATABASE_URL must be set.") from exc
    if not database_url:
        raise ImproperlyConfigured("DATABASE_URL must be set.")

    try:
        db_config = dj_database_url.parse(database_url)
    except Exception as exc:
        raise ImproperlyConfigured(f"DATABASE_URL is invalid: {exc}") from exc
    if not db_config or not db_config.get("ENGINE"):
        raise ImproperlyConfigured("DATABASE_URL must be a valid database URL.")
    if not debug and "postgresql" not in db_config["ENGINE"]:
        raise ImproperlyConfigured(
            "PostgreSQL is required for DATABASE_URL when DJANGO_DEBUG is false."
        )

    celery_broker_url = (
        config("CELERY_BROKER_URL", default="") or config("REDIS_URL", default="")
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
