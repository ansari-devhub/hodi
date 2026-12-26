"""Core domain service for concurrency-safe scan ingestion."""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from monitoring.models import Agent, Alert, Device, Scan
from monitoring.tasks import enqueue_alert_delivery


@dataclass(frozen=True)
class ScanIngestionResult:
    scan_id: uuid.UUID
    duplicate: bool
    was_baseline: bool
    devices_processed: int
    new_devices: int
    alerts_created: int


def deduplicate_scan_devices(devices: list[dict[str, str]]) -> dict[str, str]:
    """Collapse duplicate MAC entries within one scan, preferring IPv4 over IPv6."""
    deduped: dict[str, str] = {}
    for entry in devices:
        mac = entry["mac"]
        ip = entry["ip"]
        if mac not in deduped:
            deduped[mac] = ip
            continue

        existing_version = ipaddress.ip_address(deduped[mac]).version
        incoming_version = ipaddress.ip_address(ip).version
        if existing_version == 6 and incoming_version == 4:
            deduped[mac] = ip
    return deduped


@transaction.atomic
def ingest_scan(
    *,
    agent: Agent,
    scan_id: uuid.UUID,
    scanned_at: datetime,
    devices: list[dict[str, str]],
) -> ScanIngestionResult:
    """Process one agent scan atomically with row-level serialization per agent."""
    locked_agent = Agent.objects.select_for_update().get(pk=agent.pk)

    if Scan.objects.filter(agent=locked_agent, scan_id=scan_id).exists():
        return ScanIngestionResult(
            scan_id=scan_id,
            duplicate=True,
            was_baseline=False,
            devices_processed=0,
            new_devices=0,
            alerts_created=0,
        )

    deduped = deduplicate_scan_devices(devices)
    received_at = timezone.now()
    is_baseline_scan = locked_agent.baseline_completed_at is None and len(deduped) > 0

    scan = Scan.objects.create(
        agent=locked_agent,
        scan_id=scan_id,
        scanned_at=scanned_at,
        device_count=len(deduped),
        was_baseline=is_baseline_scan,
    )

    locked_agent.last_received_at = received_at
    if locked_agent.last_scanned_at is None or scanned_at > locked_agent.last_scanned_at:
        locked_agent.last_scanned_at = scanned_at
    if is_baseline_scan:
        locked_agent.baseline_completed_at = received_at
    locked_agent.save(
        update_fields=[
            "last_received_at",
            "last_scanned_at",
            "baseline_completed_at",
            "updated_at",
        ]
    )

    existing_by_mac = (
        {
            device.mac: device
            for device in Device.objects.filter(agent=locked_agent, mac__in=deduped.keys())
        }
        if deduped
        else {}
    )

    devices_to_update: list[Device] = []
    devices_to_create: list[Device] = []

    for mac, ip in deduped.items():
        existing = existing_by_mac.get(mac)
        if existing is not None:
            changed = False
            if scanned_at >= existing.last_seen_at:
                existing.last_seen_at = scanned_at
                existing.last_ip = ip
                changed = True
            if scanned_at < existing.first_seen_at:
                existing.first_seen_at = scanned_at
                changed = True
            if changed:
                existing.updated_at = received_at
                devices_to_update.append(existing)
        else:
            trust_status = (
                Device.TrustStatus.PENDING_REVIEW
                if is_baseline_scan
                else Device.TrustStatus.UNKNOWN
            )
            devices_to_create.append(
                Device(
                    agent=locked_agent,
                    mac=mac,
                    trust_status=trust_status,
                    last_ip=ip,
                    first_seen_at=scanned_at,
                    last_seen_at=scanned_at,
                )
            )

    if devices_to_update:
        Device.objects.bulk_update(
            devices_to_update,
            ["first_seen_at", "last_seen_at", "last_ip", "updated_at"],
        )

    created_devices: list[Device] = []
    if devices_to_create:
        created_devices = Device.objects.bulk_create(devices_to_create)

    created_alerts: list[Alert] = []
    if not is_baseline_scan and created_devices:
        created_alerts = Alert.objects.bulk_create(
            [
                Alert(
                    agent=locked_agent,
                    device=device,
                    alert_type=Alert.AlertType.NEW_DEVICE,
                    triggered_by_scan=scan,
                    delivery_status=Alert.DeliveryStatus.PENDING,
                )
                for device in created_devices
            ]
        )
        for alert in created_alerts:
            transaction.on_commit(lambda aid=alert.id: enqueue_alert_delivery(aid))

    return ScanIngestionResult(
        scan_id=scan_id,
        duplicate=False,
        was_baseline=is_baseline_scan,
        devices_processed=len(deduped),
        new_devices=len(created_devices),
        alerts_created=len(created_alerts),
    )
