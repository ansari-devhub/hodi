"""URL routes for monitoring API v1."""

from django.urls import path

from monitoring.views import ScanIngestionView

urlpatterns = [
    path("scans/", ScanIngestionView.as_view(), name="scan-ingest"),
]
