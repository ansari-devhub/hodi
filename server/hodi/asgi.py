"""ASGI config for Hodi."""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "hodi.settings")

application = get_asgi_application()
