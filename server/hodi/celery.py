"""Celery application configuration for Hodi."""

import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hodi.settings")

app = Celery("hodi")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
