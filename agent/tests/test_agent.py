"""Step 6 tests: agent config, Windows ARP/SSID parsing, idempotent retries, and runner."""

import ipaddress
import json
import uuid
from datetime import UTC, datetime

import httpx
import pytest

from hodi_agent.client import (
    AgentAuthError,
    AgentDeliveryError,
    AgentRequestError,
    build_scan_payload,
    post_scan,
)
from hodi_agent.config import AgentConfig, AgentConfigError, load_agent_config
from hodi_agent.runner import run_once
from hodi_agent.scanner import (
    DiscoveredDevice,
    normalize_unicast_mac,
    parse_arp_table,
    parse_wifi_ssid,
    warm_arp_cache,
)

SAMPLE_WINDOWS_ARP = """
Interface: 192.168.1.15 --- 0xc
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.42          02-11-22-33-44-55     dynamic
  192.168.1.43          02-11-22-33-44-55     dynamic
  192.168.1.99          00-00-00-00-00-00     invalid
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static

Interface: 172.24.144.1 --- 0x19
  Internet Address      Physical Address      Type
  172.24.144.20         00-15-5d-ab-cd-ef     dynamic
  172.24.159.255        ff-ff-ff-ff-ff-ff     static
"""

SAMPLE_NETSH_CONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    State                  : connected
    SSID                   : HomeFiber-5G
    BSSID                  : aa:bb:cc:dd:ee:01
    Network type           : Infrastructure
"""

SAMPLE_NETSH_DISCONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    State                  : disconnected
"""


class TestAgentConfig:
    def test_valid_local_http_and_remote_https_configs(self):
        local = load_agent_config(
            {
                "HODI_API_URL": "http://127.0.0.1:8000/",
                "HODI_API_KEY": "hodi_12345678_secretvalue",
                "HODI_ALLOWED_SSID": "HomeFiber-5G",
                "HODI_SUBNET": "192.168.1.0/24",
            }
        )
        assert local.api_url == "http://127.0.0.1:8000"
        assert local.scan_interval_seconds == 60
        assert local.allowed_ssid == "HomeFiber-5G"
        assert local.subnet == ipaddress.IPv4Network("192.168.1.0/24")

        remote = load_agent_config(
            {
                "HODI_API_URL": "https://hodi.home.arpa",
                "HODI_API_KEY": "hodi_12345678_secretvalue",
            }
        )
        assert remote.api_url == "https://hodi.home.arpa"

    def test_rejects_plaintext_http_for_remote_host(self):
        with pytest.raises(AgentConfigError, match="https://"):
            load_agent_config(
                {
                    "HODI_API_URL": "http://192.168.1.50:8000",
                    "HODI_API_KEY": "hodi_12345678_secretvalue",
                }
            )

    def test_missing_required_fields_fail_fast(self):
        with pytest.raises(AgentConfigError, match="HODI_API_URL"):
            load_agent_config({"HODI_API_KEY": "hodi_12345678_secret"})

        with pytest.raises(AgentConfigError, match="HODI_API_KEY"):
            load_agent_config({"HODI_API_URL": "http://localhost:8000"})

        with pytest.raises(AgentConfigError, match="start with 'hodi_'"):
            load_agent_config(
                {
                    "HODI_API_URL": "http://localhost:8000",
                    "HODI_API_KEY": "bad-prefix",
                }
            )

    def test_loads_dotenv_and_lets_env_override(self, tmp_path):
        env_file = tmp_path / ".env"
        env_file.write_text(
            "HODI_API_URL=http://localhost:8000\n"
            "HODI_API_KEY=hodi_aaaaaaaa_fromfile\n"
            "HODI_SCAN_INTERVAL_SECONDS=90\n",
            encoding="utf-8",
        )
        cfg = load_agent_config(
            {"HODI_API_KEY": "hodi_bbbbbbbb_fromenv"},
            env_file=env_file,
        )
        assert cfg.api_key == "hodi_bbbbbbbb_fromenv"
        assert cfg.scan_interval_seconds == 90


class TestWindowsScannerParsing:
    def test_parse_arp_table_filters_virtual_subnets_broadcast_multicast_and_zero_mac(self):
        subnet = ipaddress.IPv4Network("192.168.1.0/24")
        devices = parse_arp_table(SAMPLE_WINDOWS_ARP, subnet=subnet)

        assert devices == [
            DiscoveredDevice(mac="02:11:22:33:44:55", ip="192.168.1.42"),
            DiscoveredDevice(mac="aa:bb:cc:dd:ee:01", ip="192.168.1.1"),
        ]

    @pytest.mark.parametrize(
        "bad_mac",
        [
            "00-00-00-00-00-00",
            "ff-ff-ff-ff-ff-ff",
            "01-00-5e-00-00-01",
            "33-33-00-00-00-01",
            "not-a-mac",
        ],
    )
    def test_normalize_unicast_mac_filters_invalid_and_non_unicast(self, bad_mac):
        assert normalize_unicast_mac(bad_mac) is None

    def test_parse_wifi_ssid_extracts_ssid_and_ignores_bssid(self):
        assert parse_wifi_ssid(SAMPLE_NETSH_CONNECTED) == "HomeFiber-5G"
        assert parse_wifi_ssid(SAMPLE_NETSH_DISCONNECTED) is None

    def test_warm_arp_cache_refuses_oversized_subnet(self):
        giant_subnet = ipaddress.IPv4Network("10.0.0.0/16")
        probed = warm_arp_cache(giant_subnet, max_hosts=256, settle_seconds=0)
        assert probed == 0


class TestReporterAndRetries:
    def _config(self, *, max_retries: int = 3, allowed_ssid: str | None = None) -> AgentConfig:
        return AgentConfig(
            api_url="https://hodi.home.arpa",
            api_key="hodi_12345678_supersecret",
            max_retries=max_retries,
            allowed_ssid=allowed_ssid,
            ping_sweep=False,
        )

    def test_post_scan_succeeds_with_bearer_header(self):
        seen_requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append(request)
            return httpx.Response(
                201,
                json={"scan_id": "abc", "status": "accepted", "devices_processed": 1},
            )

        payload = build_scan_payload(
            [DiscoveredDevice(mac="aa:bb:cc:dd:ee:01", ip="192.168.1.1")],
            scan_id=uuid.UUID("11111111-1111-1111-1111-111111111111"),
            scanned_at=datetime(2026, 12, 29, 10, 0, 0, tzinfo=UTC),
        )
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            result = post_scan(
                client=client,
                config=self._config(),
                payload=payload,
                sleep_fn=lambda _: None,
            )

        assert result["status"] == "accepted"
        assert len(seen_requests) == 1
        assert seen_requests[0].url == httpx.URL("https://hodi.home.arpa/api/v1/scans/")
        assert seen_requests[0].headers["Authorization"] == "Bearer hodi_12345678_supersecret"

    def test_timeout_retries_with_identical_scan_id_and_accepts_200_duplicate(self):
        seen_scan_ids: list[str] = []
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen_scan_ids.append(body["scan_id"])
            if len(seen_scan_ids) == 1:
                raise httpx.ReadTimeout("timed out after server committed")
            return httpx.Response(
                200,
                json={"scan_id": body["scan_id"], "status": "duplicate", "devices_processed": 0},
            )

        payload = build_scan_payload([DiscoveredDevice(mac="aa:bb:cc:dd:ee:01", ip="192.168.1.1")])
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            result = post_scan(
                client=client,
                config=self._config(max_retries=2),
                payload=payload,
                sleep_fn=sleeps.append,
            )

        assert result["status"] == "duplicate"
        assert len(seen_scan_ids) == 2
        assert seen_scan_ids[0] == seen_scan_ids[1] == payload["scan_id"]
        assert sleeps == [1.0]

    def test_503_exhausts_retries_and_raises_delivery_error(self):
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            return httpx.Response(503, text="Service Unavailable")

        payload = build_scan_payload([])
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(AgentDeliveryError, match="HTTP 503"):
                post_scan(
                    client=client,
                    config=self._config(max_retries=2),
                    payload=payload,
                    sleep_fn=lambda _: None,
                )

        assert attempts == 3

    def test_401_and_400_fail_immediately_without_retrying(self):
        for status_code, expected_exc in ((401, AgentAuthError), (400, AgentRequestError)):
            attempts = 0

            def handler(request: httpx.Request, code: int = status_code) -> httpx.Response:
                nonlocal attempts
                attempts += 1
                return httpx.Response(code, json={"detail": "error"})

            payload = build_scan_payload([])
            with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                with pytest.raises(expected_exc):
                    post_scan(
                        client=client,
                        config=self._config(max_retries=3),
                        payload=payload,
                        sleep_fn=lambda _: None,
                    )
            assert attempts == 1

    def test_run_once_skips_when_ssid_does_not_match(self):
        scan_called = False
        http_called = False

        def fake_scan(**kwargs):
            nonlocal scan_called
            scan_called = True
            return []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal http_called
            http_called = True
            return httpx.Response(201, json={"status": "accepted"})

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            result = run_once(
                self._config(allowed_ssid="HomeFiber-5G"),
                client=client,
                ssid_fn=lambda: "CoffeeShop-Guest",
                scan_fn=fake_scan,
                sleep_fn=lambda _: None,
            )

        assert result is None
        assert scan_called is False
        assert http_called is False
