"""Core domain models and database invariants for Hodi."""

from __future__ import annotations

import uuid

from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import F, Q

from monitoring.api_keys import generate_api_key, parse_api_key_prefix, verify_api_key
from monitoring.mac import validate_normalized_mac


class AgentManager(models.Manager["Agent"]):
    def create_with_api_key(self, name: str, *, is_active: bool = True) -> tuple[Agent, str]:
        """Create an Agent storing only key_prefix and salted key_hash; return (agent, raw_key)."""
        cleaned_name = name.strip()
        if not cleaned_name:
            raise ValidationError("Agent name must not be empty.")

        generated = generate_api_key()
        agent = self.create(
            name=cleaned_name,
            key_prefix=generated.prefix,
            key_hash=generated.key_hash,
            is_active=is_active,
        )
        return agent, generated.raw_key

    def authenticate(self, raw_key: str) -> Agent | None:
        """Look up an active Agent by key prefix and verify the full key hash."""
        prefix = parse_api_key_prefix(raw_key)
        if not prefix:
            return None

        agent = self.filter(key_prefix=prefix, is_active=True).first()
        if agent is None:
            return None

        if not verify_api_key(raw_key, agent.key_hash):
            return None
        return agent


class Agent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, unique=True)
    key_prefix = models.CharField(max_length=12, unique=True, db_index=True)
    key_hash = models.CharField(max_length=128)
    is_active = models.BooleanField(default=True)
    baseline_completed_at = models.DateTimeField(null=True, blank=True)
    last_received_at = models.DateTimeField(null=True, blank=True)
    last_scanned_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = AgentManager()

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    def rotate_api_key(self) -> str:
        """Replace this agent's API key hash and return the new raw key once."""
        generated = generate_api_key()
        self.key_prefix = generated.prefix
        self.key_hash = generated.key_hash
        self.save(update_fields=["key_prefix", "key_hash", "updated_at"])
        return generated.raw_key


class Scan(models.Model):
    id = models.BigAutoField(primary_key=True)
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="scans")
    scan_id = models.UUIDField()
    scanned_at = models.DateTimeField()
    received_at = models.DateTimeField(auto_now_add=True)
    device_count = models.PositiveIntegerField()
    was_baseline = models.BooleanField(default=False)

    class Meta:
        ordering = ["-received_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["agent", "scan_id"],
                name="uniq_scan_per_agent",
            ),
        ]
        indexes = [
            models.Index(
                fields=["agent", "-received_at"],
                name="idx_scan_agent_received",
            ),
        ]

    def __str__(self) -> str:
        return f"Scan {self.scan_id} ({self.agent.name})"


class Device(models.Model):
    class TrustStatus(models.TextChoices):
        PENDING_REVIEW = "pending_review", "Pending review"
        KNOWN = "known", "Known"
        UNKNOWN = "unknown", "Unknown"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="devices")
    mac = models.CharField(max_length=17, validators=[validate_normalized_mac])
    label = models.CharField(max_length=100, blank=True, default="")
    trust_status = models.CharField(
        max_length=20,
        choices=TrustStatus.choices,
        default=TrustStatus.UNKNOWN,
    )
    last_ip = models.GenericIPAddressField()
    first_seen_at = models.DateTimeField()
    last_seen_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_seen_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["agent", "mac"],
                name="uniq_device_mac_per_agent",
            ),
            models.CheckConstraint(
                condition=Q(last_seen_at__gte=F("first_seen_at")),
                name="chk_device_last_seen_gte_first_seen",
            ),
        ]
        indexes = [
            models.Index(
                fields=["agent", "trust_status"],
                name="idx_device_agent_trust",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.label} ({self.mac})" if self.label else self.mac


class Alert(models.Model):
    class AlertType(models.TextChoices):
        NEW_DEVICE = "new_device", "New unknown device"

    class DeliveryStatus(models.TextChoices):
        PENDING = "pending", "Pending"
        SENT = "sent", "Sent"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    agent = models.ForeignKey(Agent, on_delete=models.CASCADE, related_name="alerts")
    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="alerts")
    alert_type = models.CharField(
        max_length=32,
        choices=AlertType.choices,
        default=AlertType.NEW_DEVICE,
    )
    triggered_by_scan = models.ForeignKey(
        Scan,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="alerts",
    )
    delivery_status = models.CharField(
        max_length=20,
        choices=DeliveryStatus.choices,
        default=DeliveryStatus.PENDING,
    )
    delivered_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True, default="")
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["device", "alert_type"],
                name="uniq_alert_per_device_and_type",
            ),
        ]
        indexes = [
            models.Index(
                fields=["agent", "-created_at"],
                name="idx_alert_agent_created",
            ),
        ]

    def clean(self) -> None:
        super().clean()
        if self.device_id and self.agent_id and self.device.agent_id != self.agent_id:
            raise ValidationError("Alert agent must match device agent.")

    def __str__(self) -> str:
        return f"{self.get_alert_type_display()}: {self.device.mac}"
