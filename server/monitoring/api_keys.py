"""API key generation, parsing, and salted hash verification for Hodi agents."""

import re
import secrets
from dataclasses import dataclass

from django.contrib.auth.hashers import check_password, make_password

KEY_SCHEME = "hodi"
PREFIX_HEX_BYTES = 4  # 8 hex chars
SECRET_TOKEN_BYTES = 32  # 256 bits of entropy

_RAW_KEY_PATTERN = re.compile(r"^hodi_([0-9a-f]{8})_([A-Za-z0-9_-]{32,128})$")


@dataclass(frozen=True)
class GeneratedApiKey:
    raw_key: str
    prefix: str
    key_hash: str


def generate_api_key() -> GeneratedApiKey:
    """Generate a high-entropy agent API key and its salted password hash."""
    prefix = secrets.token_hex(PREFIX_HEX_BYTES)
    secret = secrets.token_urlsafe(SECRET_TOKEN_BYTES)
    raw_key = f"{KEY_SCHEME}_{prefix}_{secret}"
    return GeneratedApiKey(
        raw_key=raw_key,
        prefix=prefix,
        key_hash=make_password(raw_key),
    )


def parse_api_key_prefix(raw_key: str) -> str | None:
    """Extract the lookup prefix from a raw API key, or return None if malformed."""
    if not isinstance(raw_key, str):
        return None
    match = _RAW_KEY_PATTERN.fullmatch(raw_key)
    if not match:
        return None
    return match.group(1)


def verify_api_key(raw_key: str, key_hash: str) -> bool:
    """Verify a raw API key against its stored salted hash."""
    if not raw_key or not key_hash:
        return False
    return check_password(raw_key, key_hash)
