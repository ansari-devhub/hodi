"""Django admin registrations for monitoring models."""

from django.contrib import admin

from monitoring.models import Agent, Alert, Device, Scan


@admin.register(Agent)
class AgentAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "key_prefix",
        "is_active",
        "baseline_completed_at",
        "last_received_at",
        "created_at",
    )
    list_filter = ("is_active",)
    search_fields = ("name", "key_prefix")
    exclude = ("key_hash",)
    readonly_fields = (
        "id",
        "key_prefix",
        "baseline_completed_at",
        "last_received_at",
        "last_scanned_at",
        "created_at",
        "updated_at",
    )

    def has_add_permission(self, request) -> bool:
        # Agents must be created via `manage.py create_agent` so the raw key is issued safely.
        return False


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = (
        "scan_id",
        "agent",
        "device_count",
        "was_baseline",
        "scanned_at",
        "received_at",
    )
    list_filter = ("agent", "was_baseline")
    search_fields = ("scan_id",)
    readonly_fields = (
        "agent",
        "scan_id",
        "scanned_at",
        "received_at",
        "device_count",
        "was_baseline",
    )


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = (
        "mac",
        "label",
        "agent",
        "trust_status",
        "last_ip",
        "first_seen_at",
        "last_seen_at",
    )
    list_filter = ("agent", "trust_status")
    search_fields = ("mac", "label", "last_ip")
    readonly_fields = (
        "id",
        "agent",
        "mac",
        "first_seen_at",
        "last_seen_at",
        "created_at",
        "updated_at",
    )


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = (
        "device",
        "agent",
        "alert_type",
        "delivery_status",
        "delivered_at",
        "acknowledged_at",
        "created_at",
    )
    list_filter = ("agent", "alert_type", "delivery_status")
    search_fields = ("device__mac", "device__label")
    readonly_fields = (
        "id",
        "agent",
        "device",
        "alert_type",
        "triggered_by_scan",
        "delivered_at",
        "last_error",
        "created_at",
    )
