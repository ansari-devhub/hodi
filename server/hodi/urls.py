"""Root URL configuration for Hodi."""

from django.contrib import admin
from django.urls import include, path

from hodi.views import health_check

urlpatterns = [
    path("health/", health_check, name="health-check"),
    path("api/v1/", include("monitoring.urls")),
    path("admin/", admin.site.urls),
]
