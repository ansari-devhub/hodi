"""Step 1 tests: health check endpoint and decouple-based Django settings."""

import importlib
from unittest.mock import patch

import decouple
import pytest
from decouple import Config, RepositoryEmpty, UndefinedValueError
from django.db import OperationalError
from django.urls import reverse

import hodi.settings as hodi_settings

ENV_KEYS = (
    "SECRET_KEY",
    "DEBUG",
    "ALLOWED_HOSTS",
    "DB_NAME",
    "DB_USER",
    "DB_PASSWORD",
    "DB_HOST",
    "DB_PORT",
    "CELERY_BROKER_URL",
    "ALERT_BACKEND",
    "EMAIL_HOST_USER",
    "EMAIL_HOST_PASSWORD",
)

BASE_ENV = {
    "SECRET_KEY": "test-secret-key-not-for-production",
    "DB_PASSWORD": "test-db-password",
}


def _reload_settings(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]):
    """Reload hodi.settings against an isolated decouple config without reading .env."""
    monkeypatch.setattr(decouple.config, "config", Config(RepositoryEmpty()))
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return importlib.reload(hodi_settings)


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
        assert response.json() == {"status": "error", "database": "unavailable"}
        assert "password" not in response.content.decode()

    def test_health_check_rejects_post_requests(self, client):
        response = client.post(reverse("health-check"))

        assert response.status_code == 405


class TestSettings:
    def test_defaults_fail_closed_with_https_enabled(self, monkeypatch):
        mod = _reload_settings(monkeypatch, BASE_ENV)

        assert mod.DEBUG is False
        assert mod.ALLOWED_HOSTS == ["127.0.0.1", "localhost"]
        assert mod.DATABASES["default"] == {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": "hodi",
            "USER": "hodi",
            "PASSWORD": "test-db-password",
            "HOST": "localhost",
            "PORT": 5432,
        }
        assert mod.SECURE_SSL_REDIRECT is True
        assert mod.SESSION_COOKIE_SECURE is True
        assert mod.CSRF_COOKIE_SECURE is True
        assert mod.SECURE_HSTS_SECONDS == 31536000
        assert mod.SECURE_CONTENT_TYPE_NOSNIFF is True
        assert mod.X_FRAME_OPTIONS == "DENY"
        assert mod.CELERY_BROKER_URL == "redis://localhost:6379/0"

    def test_debug_true_disables_https_redirect(self, monkeypatch):
        mod = _reload_settings(
            monkeypatch,
            {
                **BASE_ENV,
                "DEBUG": "True",
                "ALLOWED_HOSTS": "hodi.local, 127.0.0.1",
                "DB_PORT": "5433",
            },
        )

        assert mod.DEBUG is True
        assert mod.ALLOWED_HOSTS == ["hodi.local", "127.0.0.1"]
        assert mod.DATABASES["default"]["PORT"] == 5433
        assert mod.SECURE_SSL_REDIRECT is False
        assert mod.SESSION_COOKIE_SECURE is False
        assert mod.CSRF_COOKIE_SECURE is False
        assert mod.SECURE_HSTS_SECONDS == 0

    def test_missing_secret_key_raises_error_with_no_default(self, monkeypatch):
        with pytest.raises(UndefinedValueError):
            _reload_settings(monkeypatch, {"DB_PASSWORD": "test-db-password"})

    def test_missing_db_password_raises_error_with_no_default(self, monkeypatch):
        with pytest.raises(UndefinedValueError):
            _reload_settings(monkeypatch, {"SECRET_KEY": "test-secret"})

    def test_invalid_debug_cast_raises_value_error(self, monkeypatch):
        with pytest.raises(ValueError):
            _reload_settings(monkeypatch, {**BASE_ENV, "DEBUG": "maybe"})

    def test_invalid_db_port_cast_raises_value_error(self, monkeypatch):
        with pytest.raises(ValueError):
            _reload_settings(monkeypatch, {**BASE_ENV, "DB_PORT": "not-a-port"})
