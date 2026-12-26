"""DRF serializers and strict input validation for scan ingestion."""

from datetime import UTC, timedelta

from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils import timezone
from rest_framework import serializers

from monitoring.mac import normalize_mac

MAX_DEVICES_PER_SCAN = 500
MAX_FUTURE_CLOCK_SKEW = timedelta(minutes=5)


class TimezoneAwareDateTimeField(serializers.DateTimeField):
    """DateTimeField that rejects naive timestamps instead of silently assuming a timezone."""

    def enforce_timezone(self, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise serializers.ValidationError(
                "Timestamp must include a timezone offset (e.g. 'Z' or '+00:00')."
            )
        return value.astimezone(UTC)


class DeviceSightingSerializer(serializers.Serializer):
    mac = serializers.CharField(max_length=32)
    ip = serializers.IPAddressField(protocol="both")

    def validate_mac(self, value: str) -> str:
        try:
            return normalize_mac(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc


class ScanIngestionSerializer(serializers.Serializer):
    scan_id = serializers.UUIDField()
    scanned_at = TimezoneAwareDateTimeField()
    devices = DeviceSightingSerializer(many=True, max_length=MAX_DEVICES_PER_SCAN)

    def validate_scanned_at(self, value):
        if value > timezone.now() + MAX_FUTURE_CLOCK_SKEW:
            raise serializers.ValidationError(
                "scanned_at cannot be more than 5 minutes in the future."
            )
        return value
