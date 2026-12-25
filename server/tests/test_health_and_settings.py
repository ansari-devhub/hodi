"""Step 1 tests: health check endpoint and python-decouple settings validation."""

from unittest.mock import patch

import pytest
from decouple import Config, RepositoryEmpty
from django.core.exceptions import ImproperlyConfigured
from django.db import OperationalError
from django.urls import reverse

from hodi.config import build_decouple_config, load_runtime_config

ENV_KEYS = (
    "DJANGO_DEBUG",
    "DJANGO_SECRET_KEY",
    "DJANGO_ALLOWED_HOSTS",
    "DATABASE_URL",
    "CELERY_BROKER_URL",
    "REDIS_URL",
)

VALID_PROD_ENV = {
    "DJANGO_DEBUG": "false",
    "DJANGO_SECRET_KEY": "a-very-long-random-production-secret-key-at-least-32-chars",
    "DJANGO_ALLOWED_HOSTS": "hodi.home.arpa",
    "DATABASE_URL": "postgres://hodi:secret@db.internal:5432/hodi",
    "CELERY_BROKER_URL": "redis://redis.internal:6379/0",
}


def _set_env(monkeypatch: pytest.MonkeyPatch, values: dict[str, str]) -> Config:
    """Isolate OS env vars so decouple reads only the test case's environment."""
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return Config(RepositoryEmpty())


class TestHealthCheck:
    @pytest.mark.django_db
    def test_health_check_returns_200_when_database_is_reachable(self, client):
        response = client.get(reverse("health-check"))

        assert response.status_code == 200
        assert response.json() == {"status": "ok", "database": "ok"}

    def test_health_check_returns_503_without_leaking_error_details_when_db_fails(self, client):
        with patch(
            "hodi.views.connection.cursor",
            side_effect=OperationalError("FATAL: password authentication failed for user hodi"),
        ):
            response = client.get(reverse("health-check"))

        assert response.status_code == 503
        body = response.json()
        assert body == {"status": "error", "database": "unavailable"}
        assert "password" not in response.content.decode()

    def test_health_check_rejects_post_requests(self, client):
        response = client.post(reverse("health-check"))

        assert response.status_code == 405


class TestRuntimeConfig:
    def test_production_enforces_https_and_secure_cookies(self, monkeypatch):
        cfg = load_runtime_config(_set_env(monkeypatch, VALID_PROD_ENV))

        assert cfg["DEBUG"] is False
        assert cfg["ALLOWED_HOSTS"] == ["hodi.home.arpa"]
        assert cfg["SECURE_SSL_REDIRECT"] is True
        assert cfg["SESSION_COOKIE_SECURE"] is True
        assert cfg["CSRF_COOKIE_SECURE"] is True
        assert cfg["SECURE_HSTS_SECONDS"] == 31536000
        assert cfg["SECURE_HSTS_INCLUDE_SUBDOMAINS"] is True
        assert cfg["SECURE_HSTS_PRELOAD"] is True
        assert cfg["SECURE_PROXY_SSL_HEADER"] == ("HTTP_X_FORWARDED_PROTO", "https")
        assert cfg["SECURE_CONTENT_TYPE_NOSNIFF"] is True
        assert cfg["X_FRAME_OPTIONS"] == "DENY"

    def test_local_dev_disables_https_redirect(self, monkeypatch):
        cfg = load_runtime_config(
            _set_env(
                monkeypatch,
                {
                    "DJANGO_DEBUG": "true",
                    "DJANGO_SECRET_KEY": "dev-secret",
                    "DATABASE_URL": "postgres://hodi:hodi@localhost:5433/hodi",
                },
            )
        )

        assert cfg["DEBUG"] is True
        assert cfg["ALLOWED_HOSTS"] == ["localhost", "127.0.0.1"]
        assert cfg["SECURE_SSL_REDIRECT"] is False
        assert cfg["SESSION_COOKIE_SECURE"] is False
        assert cfg["CSRF_COOKIE_SECURE"] is False
        assert cfg["SECURE_HSTS_SECONDS"] == 0

    def test_loads_from_dotenv_file_and_lets_os_env_override(self, monkeypatch, tmp_path):
        for key in ENV_KEYS:
            monkeypatch.delenv(key, raising=False)

        env_file = tmp_path / ".env"
        env_file.write_text(
            "\n".join(
                [
                    "DJANGO_DEBUG=true",
                    "DJANGO_SECRET_KEY=secret-from-dotenv",
                    "DATABASE_URL=postgres://hodi:hodi@localhost:5433/hodi",
                ]
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("DJANGO_SECRET_KEY", "secret-from-os-env")

        cfg = load_runtime_config(build_decouple_config(env_file))

        assert cfg["DEBUG"] is True
        assert cfg["SECRET_KEY"] == "secret-from-os-env"

    @pytest.mark.parametrize("bad_secret", [None, "", "   "])
    def test_missing_or_blank_secret_key_fails_fast(self, monkeypatch, bad_secret):
        env = dict(VALID_PROD_ENV)
        if bad_secret is None:
            env.pop("DJANGO_SECRET_KEY")
        else:
            env["DJANGO_SECRET_KEY"] = bad_secret

        with pytest.raises(ImproperlyConfigured, match="DJANGO_SECRET_KEY"):
            load_runtime_config(_set_env(monkeypatch, env))

    def test_short_secret_key_is_rejected_in_production(self, monkeypatch):
        env = {**VALID_PROD_ENV, "DJANGO_SECRET_KEY": "too-short"}

        with pytest.raises(ImproperlyConfigured, match="at least 32 characters"):
            load_runtime_config(_set_env(monkeypatch, env))

    def test_missing_database_url_fails_fast(self, monkeypatch):
        env = dict(VALID_PROD_ENV)
        env.pop("DATABASE_URL")

        with pytest.raises(ImproperlyConfigured, match="DATABASE_URL"):
            load_runtime_config(_set_env(monkeypatch, env))

    def test_invalid_database_url_fails_fast(self, monkeypatch):
        env = {**VALID_PROD_ENV, "DATABASE_URL": "not-a-valid-url"}

        with pytest.raises(ImproperlyConfigured, match="DATABASE_URL"):
            load_runtime_config(_set_env(monkeypatch, env))

    def test_sqlite_is_rejected_in_production(self, monkeypatch):
        env = {**VALID_PROD_ENV, "DATABASE_URL": "sqlite:///:memory:"}

        with pytest.raises(ImproperlyConfigured, match="PostgreSQL is required"):
            load_runtime_config(_set_env(monkeypatch, env))

    @pytest.mark.parametrize("bad_hosts", ["", "*"])
    def test_invalid_allowed_hosts_rejected_in_production(self, monkeypatch, bad_hosts):
        env = {**VALID_PROD_ENV, "DJANGO_ALLOWED_HOSTS": bad_hosts}

        with pytest.raises(ImproperlyConfigured, match="DJANGO_ALLOWED_HOSTS"):
            load_runtime_config(_set_env(monkeypatch, env))

    def test_missing_broker_url_rejected_in_production(self, monkeypatch):
        env = dict(VALID_PROD_ENV)
        env.pop("CELERY_BROKER_URL")

        with pytest.raises(ImproperlyConfigured, match="CELERY_BROKER_URL"):
            load_runtime_config(_set_env(monkeypatch, env))

    def test_invalid_debug_boolean_rejected(self, monkeypatch):
        env = {**VALID_PROD_ENV, "DJANGO_DEBUG": "maybe"}

        with pytest.raises(ImproperlyConfigured, match="DJANGO_DEBUG"):
            load_runtime_config(_set_env(monkeypatch, env))
