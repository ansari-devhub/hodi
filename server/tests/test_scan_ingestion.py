"""Step 3 tests: scan ingestion API auth, validation, limits, and v1 state-machine rules."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from django.urls import reverse
from rest_framework.test import APIClient

from monitoring.models import Agent, Alert, Device, Scan


@pytest.fixture
def api_client() -> APIClient:
    return APIClient()


@pytest.fixture
def provisioned_agent(db) -> tuple[Agent, str]:
    return Agent.objects.create_with_api_key("home-laptop")


def _auth_headers(raw_key: str) -> dict[str, str]:
    return {"HTTP_AUTHORIZATION": f"Bearer {raw_key}"}


def _scan_payload(
    *,
    scan_id: uuid.UUID | str | None = None,
    scanned_at: datetime | str | None = None,
    devices: list[dict[str, str]] | None = None,
) -> dict:
    if scan_id is None:
        scan_id = str(uuid.uuid4())
    if scanned_at is None:
        scanned_at = datetime.now(UTC).isoformat()
    elif isinstance(scanned_at, datetime):
        scanned_at = scanned_at.isoformat()
    if devices is None:
        devices = [{"mac": "AA-BB-CC-DD-EE-01", "ip": "192.168.1.10"}]
    return {
        "scan_id": str(scan_id),
        "scanned_at": scanned_at,
        "devices": devices,
    }


@pytest.mark.django_db
class TestScanIngestionAuth:
    def test_missing_authorization_header_returns_401(self, api_client):
        response = api_client.post(reverse("scan-ingest"), _scan_payload(), format="json")

        assert response.status_code == 401
        assert "Bearer" in response["WWW-Authenticate"]

    @pytest.mark.parametrize(
        "header_value",
        [
            "Token some-key",
            "Bearer",
            "Bearer a b",
            "Bearer malformed-key",
            "Bearer hodi_00000000_" + "a" * 43,
        ],
    )
    def test_invalid_authorization_headers_return_401(self, api_client, header_value):
        response = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(),
            format="json",
            HTTP_AUTHORIZATION=header_value,
        )

        assert response.status_code == 401

    def test_wrong_secret_for_existing_prefix_returns_401(self, api_client, provisioned_agent):
        agent, _ = provisioned_agent
        wrong_key = f"hodi_{agent.key_prefix}_{'b' * 43}"

        response = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(),
            format="json",
            **_auth_headers(wrong_key),
        )

        assert response.status_code == 401

    def test_deactivated_agent_returns_401(self, api_client, provisioned_agent):
        agent, raw_key = provisioned_agent
        agent.is_active = False
        agent.save(update_fields=["is_active"])

        response = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(),
            format="json",
            **_auth_headers(raw_key),
        )

        assert response.status_code == 401


@pytest.mark.django_db
class TestScanIngestionValidationAndLimits:
    def test_rejects_invalid_scan_id(self, api_client, provisioned_agent):
        _, raw_key = provisioned_agent
        payload = _scan_payload(scan_id="not-a-uuid")

        response = api_client.post(
            reverse("scan-ingest"), payload, format="json", **_auth_headers(raw_key)
        )

        assert response.status_code == 400
        assert "scan_id" in response.json()

    def test_rejects_naive_scanned_at_timestamp(self, api_client, provisioned_agent):
        _, raw_key = provisioned_agent
        payload = _scan_payload(scanned_at="2026-12-26T12:00:00")

        response = api_client.post(
            reverse("scan-ingest"), payload, format="json", **_auth_headers(raw_key)
        )

        assert response.status_code == 400
        assert "scanned_at" in response.json()

    def test_rejects_future_scanned_at_beyond_clock_skew(self, api_client, provisioned_agent):
        _, raw_key = provisioned_agent
        future = datetime.now(UTC) + timedelta(minutes=6)
        payload = _scan_payload(scanned_at=future)

        response = api_client.post(
            reverse("scan-ingest"), payload, format="json", **_auth_headers(raw_key)
        )

        assert response.status_code == 400
        assert "scanned_at" in response.json()

    @pytest.mark.parametrize(
        "bad_mac",
        [
            "not-a-mac",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
        ],
    )
    def test_rejects_invalid_or_non_unicast_mac(self, api_client, provisioned_agent, bad_mac):
        _, raw_key = provisioned_agent
        payload = _scan_payload(devices=[{"mac": bad_mac, "ip": "192.168.1.5"}])

        response = api_client.post(
            reverse("scan-ingest"), payload, format="json", **_auth_headers(raw_key)
        )

        assert response.status_code == 400
        assert "devices" in response.json()

    def test_rejects_invalid_ip_address(self, api_client, provisioned_agent):
        _, raw_key = provisioned_agent
        payload = _scan_payload(devices=[{"mac": "02:aa:bb:cc:dd:ee", "ip": "999.999.1.1"}])

        response = api_client.post(
            reverse("scan-ingest"), payload, format="json", **_auth_headers(raw_key)
        )

        assert response.status_code == 400
        assert "devices" in response.json()

    def test_rejects_more_than_500_devices(self, api_client, provisioned_agent):
        _, raw_key = provisioned_agent
        devices = [
            {"mac": f"02:00:00:00:{i >> 8:02x}:{i & 0xFF:02x}", "ip": "192.168.1.10"}
            for i in range(501)
        ]
        payload = _scan_payload(devices=devices)

        response = api_client.post(
            reverse("scan-ingest"), payload, format="json", **_auth_headers(raw_key)
        )

        assert response.status_code == 400
        assert "devices" in response.json()

    def test_rejects_oversized_request_body_with_413(self, api_client, provisioned_agent, settings):
        _, raw_key = provisioned_agent
        settings.DATA_UPLOAD_MAX_MEMORY_SIZE = 256
        oversized_body = json.dumps(
            _scan_payload(
                devices=[
                    {"mac": f"02:00:00:00:00:{i:02x}", "ip": "192.168.1.10"} for i in range(20)
                ]
            )
        )
        assert len(oversized_body.encode()) > 256

        response = api_client.post(
            reverse("scan-ingest"),
            data=oversized_body,
            content_type="application/json",
            **_auth_headers(raw_key),
        )

        assert response.status_code == 413
        assert response.json() == {"detail": "Request payload too large."}


@pytest.mark.django_db
class TestScanIngestionRules:
    def test_empty_first_scan_does_not_lock_baseline_and_first_non_empty_scan_sets_baseline(
        self, api_client, provisioned_agent
    ):
        agent, raw_key = provisioned_agent
        t1 = datetime.now(UTC) - timedelta(minutes=2)
        t2 = datetime.now(UTC) - timedelta(minutes=1)

        # Scan 1: empty -> records liveness, does NOT complete baseline
        r1 = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(scanned_at=t1, devices=[]),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r1.status_code == 201
        assert r1.json()["was_baseline"] is False
        agent.refresh_from_db()
        assert agent.baseline_completed_at is None
        assert agent.last_received_at is not None

        # Scan 2: first non-empty scan -> establishes baseline with 0 alerts
        r2 = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=t2,
                devices=[
                    {"mac": "AA-BB-CC-DD-EE-01", "ip": "192.168.1.10"},
                    {"mac": "AA:BB:CC:DD:EE:02", "ip": "192.168.1.11"},
                ],
            ),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r2.status_code == 201
        assert r2.json()["was_baseline"] is True
        assert r2.json()["devices_processed"] == 2
        assert r2.json()["new_devices"] == 2
        assert r2.json()["alerts_created"] == 0

        agent.refresh_from_db()
        assert agent.baseline_completed_at is not None
        assert Alert.objects.count() == 0
        assert set(
            Device.objects.filter(agent=agent).values_list("mac", "trust_status")
        ) == {
            ("aa:bb:cc:dd:ee:01", Device.TrustStatus.PENDING_REVIEW),
            ("aa:bb:cc:dd:ee:02", Device.TrustStatus.PENDING_REVIEW),
        }

    def test_post_baseline_new_mac_creates_exactly_one_alert(self, api_client, provisioned_agent):
        agent, raw_key = provisioned_agent
        t1 = datetime.now(UTC) - timedelta(minutes=3)
        t2 = datetime.now(UTC) - timedelta(minutes=2)
        t3 = datetime.now(UTC) - timedelta(minutes=1)

        # Baseline scan
        api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=t1,
                devices=[{"mac": "02:00:00:00:00:01", "ip": "192.168.1.1"}],
            ),
            format="json",
            **_auth_headers(raw_key),
        )

        # Post-baseline scan introduces a brand-new MAC
        r2 = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=t2,
                devices=[
                    {"mac": "02:00:00:00:00:01", "ip": "192.168.1.1"},
                    {"mac": "02-00-00-00-00-99", "ip": "192.168.1.99"},
                ],
            ),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r2.status_code == 201
        assert r2.json()["was_baseline"] is False
        assert r2.json()["new_devices"] == 1
        assert r2.json()["alerts_created"] == 1

        intruder = Device.objects.get(agent=agent, mac="02:00:00:00:00:99")
        assert intruder.trust_status == Device.TrustStatus.UNKNOWN
        assert Alert.objects.filter(agent=agent, device=intruder).count() == 1

        # Subsequent scan seeing the same MAC again updates last_seen/IP, creates 0 new alerts
        r3 = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=t3,
                devices=[{"mac": "02:00:00:00:00:99", "ip": "192.168.1.120"}],
            ),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r3.status_code == 201
        assert r3.json()["new_devices"] == 0
        assert r3.json()["alerts_created"] == 0
        intruder.refresh_from_db()
        assert intruder.last_seen_at == t3
        assert intruder.last_ip == "192.168.1.120"
        assert Alert.objects.filter(agent=agent, device=intruder).count() == 1

    def test_repeated_scan_id_is_a_complete_no_op(self, api_client, provisioned_agent):
        agent, raw_key = provisioned_agent
        fixed_scan_id = uuid.uuid4()
        t1 = datetime.now(UTC) - timedelta(minutes=2)
        t2 = datetime.now(UTC) - timedelta(minutes=1)

        r1 = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scan_id=fixed_scan_id,
                scanned_at=t1,
                devices=[{"mac": "02:00:00:00:00:01", "ip": "192.168.1.10"}],
            ),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r1.status_code == 201

        agent.refresh_from_db()
        original_received_at = agent.last_received_at

        # Re-send the exact same scan_id even with newer timestamp & a brand-new MAC -> NO EFFECT
        r2 = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scan_id=fixed_scan_id,
                scanned_at=t2,
                devices=[
                    {"mac": "02:00:00:00:00:01", "ip": "192.168.1.99"},
                    {"mac": "02:00:00:00:00:02", "ip": "192.168.1.88"},
                ],
            ),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r2.status_code == 200
        assert r2.json()["status"] == "duplicate"
        assert r2.json()["alerts_created"] == 0

        agent.refresh_from_db()
        assert agent.last_received_at == original_received_at
        assert agent.last_scanned_at == t1
        assert Scan.objects.filter(agent=agent).count() == 1
        assert Device.objects.filter(agent=agent).count() == 1
        device = Device.objects.get(agent=agent, mac="02:00:00:00:00:01")
        assert device.last_seen_at == t1
        assert device.last_ip == "192.168.1.10"
        assert Alert.objects.count() == 0

    def test_late_older_scan_does_not_move_last_seen_or_ip_backwards_but_alerts_on_new_mac(
        self, api_client, provisioned_agent
    ):
        agent, raw_key = provisioned_agent
        t_old = datetime.now(UTC) - timedelta(minutes=10)
        t_new = datetime.now(UTC) - timedelta(minutes=1)

        # Newer scan arrives first (establishes baseline)
        api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=t_new,
                devices=[{"mac": "02:00:00:00:00:01", "ip": "192.168.1.50"}],
            ),
            format="json",
            **_auth_headers(raw_key),
        )

        # Late older scan arrives afterwards with existing MAC (older IP) + brand-new MAC
        r_late = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=t_old,
                devices=[
                    {"mac": "02:00:00:00:00:01", "ip": "192.168.1.12"},
                    {"mac": "02:00:00:00:00:02", "ip": "192.168.1.77"},
                ],
            ),
            format="json",
            **_auth_headers(raw_key),
        )
        assert r_late.status_code == 201
        assert r_late.json()["new_devices"] == 1
        assert r_late.json()["alerts_created"] == 1

        # Existing device keeps newer last_seen_at & last_ip, while first_seen_at moves earlier
        existing = Device.objects.get(agent=agent, mac="02:00:00:00:00:01")
        assert existing.last_seen_at == t_new
        assert existing.last_ip == "192.168.1.50"
        assert existing.first_seen_at == t_old

        # Agent's last_scanned_at also does not move backwards
        agent.refresh_from_db()
        assert agent.last_scanned_at == t_new

        # New MAC discovered in late scan is still recorded & alerted
        late_new = Device.objects.get(agent=agent, mac="02:00:00:00:00:02")
        assert late_new.first_seen_at == t_old
        assert late_new.last_seen_at == t_old
        assert Alert.objects.filter(agent=agent, device=late_new).count() == 1

    def test_duplicate_macs_in_single_scan_are_deduplicated_preferring_ipv4(
        self, api_client, provisioned_agent
    ):
        agent, raw_key = provisioned_agent
        now = datetime.now(UTC)

        response = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scanned_at=now,
                devices=[
                    {"mac": "02:aa:bb:cc:dd:ee", "ip": "fe80::1"},
                    {"mac": "02-AA-BB-CC-DD-EE", "ip": "192.168.1.42"},
                ],
            ),
            format="json",
            **_auth_headers(raw_key),
        )

        assert response.status_code == 201
        assert response.json()["devices_processed"] == 1
        device = Device.objects.get(agent=agent, mac="02:aa:bb:cc:dd:ee")
        assert device.last_ip == "192.168.1.42"

    def test_cross_agent_isolation_for_same_mac_and_scan_id(self, api_client):
        agent_a, key_a = Agent.objects.create_with_api_key("agent-a")
        agent_b, key_b = Agent.objects.create_with_api_key("agent-b")
        shared_scan_id = uuid.uuid4()
        now = datetime.now(UTC)

        r_a = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scan_id=shared_scan_id,
                scanned_at=now,
                devices=[{"mac": "02:11:22:33:44:55", "ip": "192.168.1.10"}],
            ),
            format="json",
            **_auth_headers(key_a),
        )
        r_b = api_client.post(
            reverse("scan-ingest"),
            _scan_payload(
                scan_id=shared_scan_id,
                scanned_at=now,
                devices=[{"mac": "02:11:22:33:44:55", "ip": "10.0.0.10"}],
            ),
            format="json",
            **_auth_headers(key_b),
        )

        assert r_a.status_code == 201
        assert r_b.status_code == 201
        assert Device.objects.filter(agent=agent_a, mac="02:11:22:33:44:55").exists()
        assert Device.objects.filter(agent=agent_b, mac="02:11:22:33:44:55").exists()
