"""Django settings for Hodi."""

import os
from pathlib import Path

import environ

from hodi.config import load_runtime_config

# server/hodi/settings.py -> BASE_DIR is server/, REPO_ROOT is hodi/
BASE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BASE_DIR.parent

# Load .env from repo root if present; real OS environment variables take precedence.
_env_file = REPO_ROOT / ".env"
if _env_file.is_file():
    environ.Env.read_env(_env_file, overwrite=False)

_runtime = load_runtime_config(os.environ)

SECRET_KEY: str = _runtime["SECRET_KEY"]
DEBUG: bool = _runtime["DEBUG"]
ALLOWED_HOSTS: list[str] = _runtime["ALLOWED_HOSTS"]
DATABASES: dict = _runtime["DATABASES"]
CELERY_BROKER_URL: str = _runtime["CELERY_BROKER_URL"]

SECURE_SSL_REDIRECT: bool = _runtime["SECURE_SSL_REDIRECT"]
SESSION_COOKIE_SECURE: bool = _runtime["SESSION_COOKIE_SECURE"]
CSRF_COOKIE_SECURE: bool = _runtime["CSRF_COOKIE_SECURE"]
SECURE_HSTS_SECONDS: int = _runtime["SECURE_HSTS_SECONDS"]
SECURE_HSTS_INCLUDE_SUBDOMAINS: bool = _runtime["SECURE_HSTS_INCLUDE_SUBDOMAINS"]
SECURE_HSTS_PRELOAD: bool = _runtime["SECURE_HSTS_PRELOAD"]
SECURE_PROXY_SSL_HEADER = _runtime["SECURE_PROXY_SSL_HEADER"]
SECURE_CONTENT_TYPE_NOSNIFF: bool = _runtime["SECURE_CONTENT_TYPE_NOSNIFF"]
X_FRAME_OPTIONS: str = _runtime["X_FRAME_OPTIONS"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "hodi.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "hodi.wsgi.application"
ASGI_APPLICATION = "hodi.asgi.application"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Global request size cap (128 KB) as defense-in-depth for API payloads.
DATA_UPLOAD_MAX_MEMORY_SIZE = 131_072

REST_FRAMEWORK = {
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
    "DEFAULT_PARSER_CLASSES": [
        "rest_framework.parsers.JSONParser",
    ],
    "DEFAULT_AUTHENTICATION_CLASSES": [],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
}
