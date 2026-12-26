"""MAC address normalization and validation utilities."""

import re

from django.core.exceptions import ValidationError

_MAC_PATTERNS = (
    re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$"),  # aa:bb:cc:dd:ee:ff
    re.compile(r"^[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}$"),  # aa-bb-cc-dd-ee-ff (Windows arp -a)
    re.compile(r"^[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}$"),  # aabb.ccdd.eeff (Cisco)
    re.compile(r"^[0-9a-fA-F]{12}$"),  # aabbccddeeff
)

_CANONICAL_MAC_PATTERN = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_ZERO_MAC = "00:00:00:00:00:00"
_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


def normalize_mac(value: str) -> str:
    """Validate and normalize a unicast MAC address to lowercase colon-separated form."""
    if not isinstance(value, str):
        raise ValidationError("MAC address must be a string.")

    cleaned = value.strip()
    if not any(pattern.fullmatch(cleaned) for pattern in _MAC_PATTERNS):
        raise ValidationError(f"Invalid MAC address format: {value!r}.")

    hex_digits = re.sub(r"[:\-.]", "", cleaned).lower()
    normalized = ":".join(hex_digits[i : i + 2] for i in range(0, 12, 2))

    if normalized == _ZERO_MAC:
        raise ValidationError("All-zero MAC address (00:00:00:00:00:00) is not allowed.")
    if normalized == _BROADCAST_MAC:
        raise ValidationError("Broadcast MAC address (ff:ff:ff:ff:ff:ff) is not allowed.")

    first_octet = int(hex_digits[:2], 16)
    if first_octet & 1:
        raise ValidationError(f"Multicast MAC address ({normalized}) is not allowed.")

    return normalized


def validate_normalized_mac(value: str) -> None:
    """Model field validator ensuring stored MACs are already canonical and unicast."""
    if not isinstance(value, str) or not _CANONICAL_MAC_PATTERN.fullmatch(value):
        raise ValidationError("MAC address must be normalized lowercase colon-separated hex.")
    normalize_mac(value)
