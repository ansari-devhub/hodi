"""Step 2 tests: MAC normalization, API key hashing, CLI provisioning, and DB constraints."""

import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, transaction

from monitoring.api_keys import generate_api_key, parse_api_key_prefix, verify_api_key
from monitoring.mac import normalize_mac, validate_normalized_mac
from monitoring.models import Agent, Alert, Device, Scan


class TestMacNormalization:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
            ("aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff"),
            ("  A4-5E-60-C1-22-09  ", "a4:5e:60:c1:22:09"),
            ("a45e.60c1.2209", "a4:5e:60:c1:22:09"),
            ("A45E60C12209", "a4:5e:60:c1:22:09"),
            # Locally administered unicast MAC (bit 1=1, bit 0=0, e.g. phone private Wi-Fi)
            ("02:11:22:33:44:55", "02:11:22:33:44:55"),
        ],
    )
    def test_valid_unicast_mac_formats_normalize(self, raw, expected):
        assert normalize_mac(raw) == expected

    @pytest.mark.parametrize(
        "bad_mac",
        [
            "",
            "   ",
            "not-a-mac",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "aa:bb-cc:dd:ee:ff",
            "gg:bb:cc:dd:ee:ff",
            "00:00:00:00:00:00",  # all-zero
            "ff:ff:ff:ff:ff:ff",  # broadcast
            "FF-FF-FF-FF-FF-FF",  # broadcast (Windows format)
            "01:00:5e:00:00:01",  # IPv4 multicast (LSB of first octet is 1)
            "33:33:00:00:00:01",  # IPv6 multicast (LSB of first octet is 1)
            12345,
        ],
    )
    def test_invalid_or_non_unicast_mac_rejected(self, bad_mac):
        with pytest.raises(ValidationError):
            normalize_mac(bad_mac)

    def test_validate_normalized_mac_rejects_unnormalized_input(self):
        with pytest.raises(ValidationError):
            validate_normalized_mac("AA:BB:CC:DD:EE:FF")
        with pytest.raises(ValidationError):
            validate_normalized_mac("aa-bb-cc-dd-ee-ff")


class TestApiKeysAndAgentAuth:
    def test_generate_and_verify_api_key(self):
        generated = generate_api_key()

        assert generated.raw_key.startswith(f"hodi_{generated.prefix}_")
        assert generated.key_hash != generated.raw_key
        assert generated.raw_key not in generated.key_hash
        assert parse_api_key_prefix(generated.raw_key) == generated.prefix
        assert verify_api_key(generated.raw_key, generated.key_hash) is True
        assert verify_api_key(generated.raw_key + "x", generated.key_hash) is False

    @pytest.mark.parametrize(
        "malformed",
        [
            "",
            "hodi_",
            "hodi_short_secret",
            "other_12345678_" + "a" * 43,
            "hodi_ZZZZZZZZ_" + "a" * 43,
            "hodi_12345678_short",
            "hodi_12345678_" + "a" * 43 + " trailing",
        ],
    )
    def test_parse_api_key_prefix_rejects_malformed_keys(self, malformed):
        assert parse_api_key_prefix(malformed) is None

    @pytest.mark.django_db
    def test_agent_create_and_authenticate_and_rotate(self):
        agent, raw_key = Agent.objects.create_with_api_key("home-laptop")

        assert agent.key_hash != raw_key
        assert raw_key not in agent.key_hash
        assert Agent.objects.authenticate(raw_key) == agent

        # Wrong secret with same prefix fails
        wrong_secret = f"hodi_{agent.key_prefix}_{'a' * 43}"
        assert Agent.objects.authenticate(wrong_secret) is None

        # Unknown prefix fails
        unknown_prefix = f"hodi_00000000_{'a' * 43}"
        assert Agent.objects.authenticate(unknown_prefix) is None

        # Deactivating agent immediately blocks authentication
        agent.is_active = False
        agent.save(update_fields=["is_active"])
        assert Agent.objects.authenticate(raw_key) is None

        # Reactivating and rotating key invalidates old key and enables new key
        agent.is_active = True
        agent.save(update_fields=["is_active"])
        new_key = agent.rotate_api_key()
        assert new_key != raw_key
        assert Agent.objects.authenticate(raw_key) is None
        assert Agent.objects.authenticate(new_key) == agent

    @pytest.mark.django_db
    def test_create_agent_management_command(self):
        out = io.StringIO()
        call_command("create_agent", "living-room-laptop", stdout=out)
        output = out.getvalue()

        assert "Created agent 'living-room-laptop'" in output
        key_line = next(line for line in output.splitlines() if line.startswith("API key: "))
        raw_key = key_line.removeprefix("API key: ").strip()

        agent = Agent.objects.authenticate(raw_key)
        assert agent is not None
        assert agent.name == "living-room-laptop"

    @pytest.mark.django_db
    def test_create_agent_command_rejects_duplicate_and_blank_names(self):
        Agent.objects.create_with_api_key("home-laptop")

        with pytest.raises(CommandError, match="already exists"):
            call_command("create_agent", "home-laptop")

        with pytest.raises(CommandError, match="must not be empty"):
            call_command("create_agent", "   ")


@pytest.mark.django_db
class TestDatabaseConstraints:
    def test_scan_id_is_unique_per_agent_but_allowed_across_agents(self):
        agent_a, _ = Agent.objects.create_with_api_key("agent-a")
        agent_b, _ = Agent.objects.create_with_api_key("agent-b")
        shared_scan_id = uuid.uuid4()
        now = datetime.now(UTC)

        Scan.objects.create(agent=agent_a, scan_id=shared_scan_id, scanned_at=now, device_count=2)

        # Duplicate for same agent must fail at PostgreSQL level
        with pytest.raises(IntegrityError):
            with transaction.atomic():
                Scan.objects.create(
                    agent=agent_a, scan_id=shared_scan_id, scanned_at=now, device_count=2
                )

        # Same scan_id for a different agent succeeds
        other = Scan.objects.create(
            agent=agent_b, scan_id=shared_scan_id, scanned_at=now, device_count=1
        )
        assert other.pk is not None

    def test_device_mac_is_unique_per_agent_but_allowed_across_agents(self):
        agent_a, _ = Agent.objects.create_with_api_key("agent-a")
        agent_b, _ = Agent.objects.create_with_api_key("agent-b")
        now = datetime.now(UTC)

        Device.objects.create(
            agent=agent_a,
            mac="02:aa:bb:cc:dd:ee",
            last_ip="192.168.1.20",
            first_seen_at=now,
            last_seen_at=now,
        )

        with pytest.raises(IntegrityError):
            with transaction.atomic():
                Device.objects.create(
                    agent=agent_a,
                    mac="02:aa:bb:cc:dd:ee",
                    last_ip="192.168.1.21",
                    first_seen_at=now,
                    last_seen_at=now,
                )

        other = Device.objects.create(
            agent=agent_b,
            mac="02:aa:bb:cc:dd:ee",
            last_ip="10.0.0.20",
            first_seen_at=now,
            last_seen_at=now,
        )
        assert other.pk is not None

    def test_device_rejects_last_seen_before_first_seen_at_db_level(self):
        agent, _ = Agent.objects.create_with_api_key("agent-a")
        now = datetime.now(UTC)

        with pytest.raises(IntegrityError):
            with transaction.atomic():
                Device.objects.create(
                    agent=agent,
                    mac="02:11:22:33:44:55",
                    last_ip="192.168.1.50",
                    first_seen_at=now,
                    last_seen_at=now - timedelta(seconds=1),
                )

    def test_alert_is_unique_per_device_and_type_at_db_level(self):
        agent, _ = Agent.objects.create_with_api_key("agent-a")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent,
            mac="02:11:22:33:44:66",
            last_ip="192.168.1.60",
            first_seen_at=now,
            last_seen_at=now,
        )

        Alert.objects.create(agent=agent, device=device, alert_type=Alert.AlertType.NEW_DEVICE)

        with pytest.raises(IntegrityError):
            with transaction.atomic():
                Alert.objects.create(
                    agent=agent, device=device, alert_type=Alert.AlertType.NEW_DEVICE
                )

    def test_alert_clean_rejects_mismatched_agent_and_device(self):
        agent_a, _ = Agent.objects.create_with_api_key("agent-a")
        agent_b, _ = Agent.objects.create_with_api_key("agent-b")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent_a,
            mac="02:11:22:33:44:77",
            last_ip="192.168.1.70",
            first_seen_at=now,
            last_seen_at=now,
        )

        mismatched = Alert(agent=agent_b, device=device, alert_type=Alert.AlertType.NEW_DEVICE)
        with pytest.raises(ValidationError, match="Alert agent must match device agent"):
            mismatched.full_clean()
