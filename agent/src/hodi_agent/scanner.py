"""Windows LAN discovery: SSID guard, lightweight ARP-cache warming, and `arp -a` parsing."""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import subprocess
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\S+)",
)
_SSID_LINE_RE = re.compile(r"^\s*SSID\s*:\s*(.+?)\s*$")


@dataclass(frozen=True)
class DiscoveredDevice:
    mac: str
    ip: str


def normalize_unicast_mac(raw_mac: str) -> str | None:
    """Normalize a MAC to lowercase colon form, or return None if invalid/non-unicast."""
    cleaned = raw_mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        return None
    try:
        octets = [int(part, 16) for part in parts]
    except ValueError:
        return None

    if all(b == 0 for b in octets):
        return None
    if all(b == 0xFF for b in octets):
        return None
    if octets[0] & 1:
        # Multicast bit set (e.g., 01:00:5e:..., 33:33:...)
        return None
    return ":".join(f"{b:02x}" for b in octets)


def parse_wifi_ssid(netsh_output: str) -> str | None:
    """Extract the connected Wi-Fi SSID from `netsh wlan show interfaces` output."""
    for line in netsh_output.splitlines():
        match = _SSID_LINE_RE.match(line)
        if match:
            ssid = match.group(1).strip()
            return ssid or None
    return None


def get_connected_wifi_ssid() -> str | None:
    """Query Windows for the currently connected Wi-Fi SSID."""
    try:
        completed = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Could not query Wi-Fi SSID via netsh: %s", exc)
        return None

    if completed.returncode != 0:
        return None
    return parse_wifi_ssid(completed.stdout)


def detect_local_subnet() -> ipaddress.IPv4Network | None:
    """Determine the active outbound IPv4 address without sending packets and assume /24."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            # TEST-NET-1: asks OS routing table for default interface without sending traffic
            sock.connect(("192.0.2.1", 80))
            local_ip = sock.getsockname()[0]
    except OSError as exc:
        logger.warning("Could not detect local IPv4 address: %s", exc)
        return None

    try:
        addr = ipaddress.IPv4Address(local_ip)
    except ValueError:
        return None
    if addr.is_loopback:
        return None
    return ipaddress.IPv4Network(f"{addr}/24", strict=False)


def warm_arp_cache(
    subnet: ipaddress.IPv4Network,
    *,
    max_hosts: int = 256,
    settle_seconds: float = 1.0,
) -> int:
    """Trigger OS ARP resolution across the subnet via lightweight UDP discard probes."""
    host_count = max(0, subnet.num_addresses - 2)
    if host_count == 0:
        return 0
    if host_count > max_hosts:
        logger.warning(
            "Skipping ARP sweep for %s (%d hosts exceeds max_subnet_hosts=%d).",
            subnet,
            host_count,
            max_hosts,
        )
        return 0

    probed = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        for host in subnet.hosts():
            try:
                sock.sendto(b"", (str(host), 9))
                probed += 1
            except OSError:
                continue

    if settle_seconds > 0:
        time.sleep(settle_seconds)
    return probed


def parse_arp_table(
    arp_output: str,
    *,
    subnet: ipaddress.IPv4Network | None = None,
) -> list[DiscoveredDevice]:
    """Parse `arp -a` output into deduplicated unicast devices filtered to the target subnet."""
    by_mac: dict[str, str] = {}

    for line in arp_output.splitlines():
        match = _ARP_LINE_RE.match(line)
        if not match:
            continue

        raw_ip, raw_mac, _entry_type = match.groups()
        try:
            ip_obj = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue

        if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_unspecified:
            continue

        if subnet is not None:
            if ip_obj not in subnet:
                continue
            if ip_obj == subnet.network_address or ip_obj == subnet.broadcast_address:
                continue

        mac = normalize_unicast_mac(raw_mac)
        if mac is None:
            continue

        if mac not in by_mac:
            by_mac[mac] = str(ip_obj)

    return [DiscoveredDevice(mac=mac, ip=ip) for mac, ip in sorted(by_mac.items())]


def scan_lan(
    *,
    subnet: ipaddress.IPv4Network | None = None,
    ping_sweep: bool = True,
    max_subnet_hosts: int = 256,
) -> list[DiscoveredDevice]:
    """Scan the local subnet and return normalized unicast devices from the OS ARP table."""
    target_subnet = subnet if subnet is not None else detect_local_subnet()
    if ping_sweep and target_subnet is not None:
        warm_arp_cache(target_subnet, max_hosts=max_subnet_hosts)

    completed = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return parse_arp_table(completed.stdout, subnet=target_subnet)
