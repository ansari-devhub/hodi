"""Authenticated server-rendered dashboard views for Hodi."""

from __future__ import annotations

import uuid

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Count, F, Q
from django.http import HttpRequest, HttpResponse, HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from monitoring.forms import DeviceReviewForm
from monitoring.models import Agent, Alert, Device
from monitoring.status import AgentStatus, compute_agent_status, compute_device_presence
from monitoring.tasks import enqueue_alert_delivery


def _parse_optional_uuid(raw: str | None) -> uuid.UUID | None:
    if not raw:
        return None
    try:
        return uuid.UUID(raw)
    except ValueError:
        return None


@login_required
@require_GET
def dashboard(request: HttpRequest) -> HttpResponse:
    now = timezone.now()

    selected_agent_id = _parse_optional_uuid(request.GET.get("agent"))
    raw_trust = (request.GET.get("trust") or "").strip()
    selected_trust = raw_trust if raw_trust in Device.TrustStatus.values else ""

    agents = list(
        Agent.objects.annotate(
            pending_review_count=Count(
                "devices",
                filter=Q(devices__trust_status=Device.TrustStatus.PENDING_REVIEW),
            ),
            device_count=Count("devices"),
        ).order_by("name")
    )

    agent_rows = []
    online_agents = 0
    silent_agents = 0
    for agent in agents:
        status_val = compute_agent_status(agent, now=now)
        if status_val == AgentStatus.ONLINE:
            online_agents += 1
        else:
            silent_agents += 1
        agent_rows.append(
            {
                "agent": agent,
                "status": status_val,
                "pending_review_count": agent.pending_review_count,
                "device_count": agent.device_count,
            }
        )

    devices_qs = Device.objects.select_related("agent").order_by("-last_seen_at")
    alerts_qs = Alert.objects.select_related("agent", "device").order_by(
        F("acknowledged_at").asc(nulls_first=True),
        "-created_at",
    )

    if selected_agent_id is not None:
        devices_qs = devices_qs.filter(agent_id=selected_agent_id)
        alerts_qs = alerts_qs.filter(agent_id=selected_agent_id)

    all_scoped_devices = list(devices_qs)
    unknown_count = sum(
        1 for d in all_scoped_devices if d.trust_status == Device.TrustStatus.UNKNOWN
    )
    pending_review_total = sum(
        1 for d in all_scoped_devices if d.trust_status == Device.TrustStatus.PENDING_REVIEW
    )

    filtered_devices = (
        [d for d in all_scoped_devices if d.trust_status == selected_trust]
        if selected_trust
        else all_scoped_devices
    )
    device_rows = [
        {
            "device": device,
            "presence": compute_device_presence(device, agent=device.agent, now=now),
        }
        for device in filtered_devices
    ]

    alerts = list(alerts_qs[:50])
    unacknowledged_alerts = sum(1 for a in alerts if a.acknowledged_at is None)

    context = {
        "agent_rows": agent_rows,
        "device_rows": device_rows,
        "alerts": alerts,
        "trust_choices": Device.TrustStatus.choices,
        "selected_agent_id": str(selected_agent_id) if selected_agent_id else "",
        "selected_trust": selected_trust,
        "summary": {
            "online_agents": online_agents,
            "silent_agents": silent_agents,
            "unknown_devices": unknown_count,
            "pending_review": pending_review_total,
            "unacknowledged_alerts": unacknowledged_alerts,
        },
        "has_silent_agent": silent_agents > 0,
    }
    return render(request, "monitoring/dashboard.html", context)


@login_required
@require_POST
def review_device(request: HttpRequest, device_id: uuid.UUID) -> HttpResponse:
    device = get_object_or_404(Device, pk=device_id)
    form = DeviceReviewForm(request.POST)
    if not form.is_valid():
        return HttpResponseBadRequest("Invalid device review input.")

    with transaction.atomic():
        device.label = form.cleaned_data["label"]
        device.trust_status = form.cleaned_data["trust_status"]
        device.save(update_fields=["label", "trust_status", "updated_at"])

        if device.trust_status == Device.TrustStatus.KNOWN:
            Alert.objects.filter(
                device=device,
                acknowledged_at__isnull=True,
            ).update(acknowledged_at=timezone.now())

    messages.success(request, f"Updated {device.mac} ({device.get_trust_status_display()}).")
    return redirect("dashboard")


@login_required
@require_POST
def approve_agent_baseline(request: HttpRequest, agent_id: uuid.UUID) -> HttpResponse:
    agent = get_object_or_404(Agent, pk=agent_id)
    updated = Device.objects.filter(
        agent=agent,
        trust_status=Device.TrustStatus.PENDING_REVIEW,
    ).update(
        trust_status=Device.TrustStatus.KNOWN,
        updated_at=timezone.now(),
    )
    messages.success(
        request,
        f"Marked {updated} pending baseline device(s) as Known for {agent.name}.",
    )
    return redirect("dashboard")


@login_required
@require_POST
def acknowledge_alert(request: HttpRequest, alert_id: uuid.UUID) -> HttpResponse:
    alert = get_object_or_404(Alert, pk=alert_id)
    if alert.acknowledged_at is None:
        alert.acknowledged_at = timezone.now()
        alert.save(update_fields=["acknowledged_at"])
        messages.success(request, f"Acknowledged alert for {alert.device.mac}.")
    return redirect("dashboard")


@login_required
@require_POST
def retry_alert_delivery(request: HttpRequest, alert_id: uuid.UUID) -> HttpResponse:
    alert = get_object_or_404(Alert, pk=alert_id)
    with transaction.atomic():
        locked = Alert.objects.select_for_update().get(pk=alert.pk)
        if locked.delivery_status == Alert.DeliveryStatus.SENT:
            messages.info(request, "Alert was already delivered.")
            return redirect("dashboard")

        locked.delivery_status = Alert.DeliveryStatus.PENDING
        locked.last_error = ""
        locked.save(update_fields=["delivery_status", "last_error"])
        transaction.on_commit(lambda aid=locked.id: enqueue_alert_delivery(aid))

    messages.success(request, f"Queued delivery retry for {alert.device.mac}.")
    return redirect("dashboard")
