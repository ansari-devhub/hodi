"""URL routes for the authenticated Hodi dashboard."""

from django.urls import path

from monitoring.dashboard_views import (
    acknowledge_alert,
    approve_agent_baseline,
    dashboard,
    retry_alert_delivery,
    review_device,
)

urlpatterns = [
    path("", dashboard, name="dashboard"),
    path("devices/<uuid:device_id>/review/", review_device, name="device-review"),
    path(
        "agents/<uuid:agent_id>/approve-baseline/",
        approve_agent_baseline,
        name="agent-approve-baseline",
    ),
    path("alerts/<uuid:alert_id>/acknowledge/", acknowledge_alert, name="alert-acknowledge"),
    path("alerts/<uuid:alert_id>/retry/", retry_alert_delivery, name="alert-retry"),
]
