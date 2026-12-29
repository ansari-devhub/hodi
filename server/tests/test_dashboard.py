"""Step 5 tests: authenticated dashboard login, CSRF/method guards, device review, and alerts."""

import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse

from monitoring.models import Agent, Alert, Device

User = get_user_model()


@pytest.fixture
def owner_user(db):
    return User.objects.create_user(username="owner", password="strong-password-123")


@pytest.fixture
def auth_client(client: Client, owner_user) -> Client:
    client.force_login(owner_user)
    return client


@pytest.mark.django_db
class TestDashboardAuthenticationAndSecurity:
    def test_unauthenticated_dashboard_and_actions_redirect_to_login(self, client):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent,
            mac="02:00:00:00:00:01",
            last_ip="192.168.1.10",
            first_seen_at=now,
            last_seen_at=now,
        )
        alert = Alert.objects.create(agent=agent, device=device)

        for method, url in (
            ("get", reverse("dashboard")),
            ("post", reverse("device-review", args=[device.id])),
            ("post", reverse("agent-approve-baseline", args=[agent.id])),
            ("post", reverse("alert-acknowledge", args=[alert.id])),
            ("post", reverse("alert-retry", args=[alert.id])),
        ):
            response = getattr(client, method)(url)
            assert response.status_code == 302
            assert response["Location"].startswith(reverse("login"))

    def test_login_and_post_only_logout(self, client, owner_user):
        # Bad credentials stay unauthenticated
        bad = client.post(reverse("login"), {"username": "owner", "password": "wrong"})
        assert bad.status_code == 200
        assert "Invalid username or password" in bad.content.decode()

        # Valid credentials redirect to dashboard
        ok = client.post(
            reverse("login"),
            {"username": "owner", "password": "strong-password-123"},
        )
        assert ok.status_code == 302
        assert ok["Location"] == reverse("dashboard")

        # GET logout is rejected (405) to prevent logout CSRF
        assert client.get(reverse("logout")).status_code == 405

        # POST logout succeeds and ends session
        logged_out = client.post(reverse("logout"))
        assert logged_out.status_code == 302
        assert client.get(reverse("dashboard")).status_code == 302

    def test_mutating_endpoints_reject_get_requests(self, auth_client):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent,
            mac="02:00:00:00:00:01",
            last_ip="192.168.1.10",
            first_seen_at=now,
            last_seen_at=now,
        )
        alert = Alert.objects.create(agent=agent, device=device)

        for url in (
            reverse("device-review", args=[device.id]),
            reverse("agent-approve-baseline", args=[agent.id]),
            reverse("alert-acknowledge", args=[alert.id]),
            reverse("alert-retry", args=[alert.id]),
        ):
            assert auth_client.get(url).status_code == 405

    def test_missing_csrf_token_returns_403(self, owner_user):
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(owner_user)
        agent, _ = Agent.objects.create_with_api_key("home-laptop")

        response = csrf_client.post(reverse("agent-approve-baseline", args=[agent.id]))

        assert response.status_code == 403

    def test_unknown_ids_return_404(self, auth_client):
        missing = uuid.uuid4()
        assert (
            auth_client.post(
                reverse("device-review", args=[missing]),
                {"label": "TV", "trust_status": "known"},
            ).status_code
            == 404
        )
        assert (
            auth_client.post(reverse("agent-approve-baseline", args=[missing])).status_code == 404
        )
        assert auth_client.post(reverse("alert-acknowledge", args=[missing])).status_code == 404
        assert auth_client.post(reverse("alert-retry", args=[missing])).status_code == 404


@pytest.mark.django_db
class TestDashboardBehavior:
    def test_dashboard_renders_live_presence_silent_agent_banner_and_filters(self, auth_client):
        now = datetime.now(UTC)

        active_agent, _ = Agent.objects.create_with_api_key("active-laptop")
        active_agent.last_received_at = now - timedelta(seconds=20)
        active_agent.last_scanned_at = now - timedelta(seconds=20)
        active_agent.baseline_completed_at = now - timedelta(hours=1)
        active_agent.save()

        silent_agent, _ = Agent.objects.create_with_api_key("silent-laptop")
        silent_agent.last_received_at = now - timedelta(minutes=10)
        silent_agent.last_scanned_at = now - timedelta(minutes=10)
        silent_agent.save()

        online_dev = Device.objects.create(
            agent=active_agent,
            mac="02:00:00:00:00:01",
            trust_status=Device.TrustStatus.KNOWN,
            last_ip="192.168.1.10",
            first_seen_at=now - timedelta(minutes=1),
            last_seen_at=now - timedelta(seconds=20),
        )
        offline_dev = Device.objects.create(
            agent=active_agent,
            mac="02:00:00:00:00:02",
            trust_status=Device.TrustStatus.UNKNOWN,
            last_ip="192.168.1.20",
            first_seen_at=now - timedelta(minutes=15),
            last_seen_at=now - timedelta(minutes=10),
        )
        silent_dev = Device.objects.create(
            agent=silent_agent,
            mac="02:00:00:00:00:03",
            trust_status=Device.TrustStatus.PENDING_REVIEW,
            last_ip="192.168.1.30",
            first_seen_at=now - timedelta(minutes=10),
            last_seen_at=now - timedelta(minutes=10),
        )
        Alert.objects.create(
            agent=active_agent,
            device=offline_dev,
            delivery_status=Alert.DeliveryStatus.FAILED,
            last_error="SMTP connection timed out",
        )

        # Full dashboard renders all three presence states + alert error + silent banner
        resp = auth_client.get(reverse("dashboard"))
        assert resp.status_code == 200
        html = resp.content.decode()
        assert "badge-online" in html
        assert "badge-offline" in html
        assert "badge-unknown" in html
        assert "SMTP connection timed out" in html
        assert "scanning agents are silent" in html
        assert online_dev.mac in html
        assert offline_dev.mac in html
        assert silent_dev.mac in html

        # Filter by trust=unknown shows only unknown devices in the device rows
        filtered = auth_client.get(reverse("dashboard"), {"trust": "unknown"})
        assert filtered.status_code == 200
        assert [r["device"].mac for r in filtered.context["device_rows"]] == [offline_dev.mac]

        # Bogus query params are ignored gracefully without 500
        graceful = auth_client.get(reverse("dashboard"), {"agent": "not-a-uuid", "trust": "bogus"})
        assert graceful.status_code == 200

    def test_review_device_updates_label_and_auto_acknowledges_alert_when_known(self, auth_client):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent,
            mac="02:aa:bb:cc:dd:01",
            trust_status=Device.TrustStatus.UNKNOWN,
            last_ip="192.168.1.55",
            first_seen_at=now,
            last_seen_at=now,
        )
        alert = Alert.objects.create(agent=agent, device=device)

        # Invalid trust status returns 400 and does not mutate DB
        bad_trust = auth_client.post(
            reverse("device-review", args=[device.id]),
            {"label": "Router", "trust_status": "superuser"},
        )
        assert bad_trust.status_code == 400
        device.refresh_from_db()
        assert device.trust_status == Device.TrustStatus.UNKNOWN
        assert device.label == ""

        # Over-length label (>100 chars) returns 400 and does not mutate DB
        bad_label = auth_client.post(
            reverse("device-review", args=[device.id]),
            {"label": "x" * 101, "trust_status": Device.TrustStatus.KNOWN},
        )
        assert bad_label.status_code == 400
        device.refresh_from_db()
        assert device.trust_status == Device.TrustStatus.UNKNOWN

        # Valid review marking Known saves trimmed label and auto-acknowledges alert
        ok = auth_client.post(
            reverse("device-review", args=[device.id]),
            {"label": "  Living Room TV  ", "trust_status": Device.TrustStatus.KNOWN},
        )
        assert ok.status_code == 302
        device.refresh_from_db()
        alert.refresh_from_db()
        assert device.label == "Living Room TV"
        assert device.trust_status == Device.TrustStatus.KNOWN
        assert alert.acknowledged_at is not None

    def test_approve_baseline_marks_only_pending_review_for_target_agent(self, auth_client):
        agent_a, _ = Agent.objects.create_with_api_key("agent-a")
        agent_b, _ = Agent.objects.create_with_api_key("agent-b")
        now = datetime.now(UTC)

        pending_a = Device.objects.create(
            agent=agent_a,
            mac="02:00:00:00:00:01",
            trust_status=Device.TrustStatus.PENDING_REVIEW,
            last_ip="192.168.1.10",
            first_seen_at=now,
            last_seen_at=now,
        )
        unknown_a = Device.objects.create(
            agent=agent_a,
            mac="02:00:00:00:00:02",
            trust_status=Device.TrustStatus.UNKNOWN,
            last_ip="192.168.1.99",
            first_seen_at=now,
            last_seen_at=now,
        )
        pending_b = Device.objects.create(
            agent=agent_b,
            mac="02:00:00:00:00:03",
            trust_status=Device.TrustStatus.PENDING_REVIEW,
            last_ip="10.0.0.10",
            first_seen_at=now,
            last_seen_at=now,
        )

        resp = auth_client.post(reverse("agent-approve-baseline", args=[agent_a.id]))
        assert resp.status_code == 302

        pending_a.refresh_from_db()
        unknown_a.refresh_from_db()
        pending_b.refresh_from_db()
        assert pending_a.trust_status == Device.TrustStatus.KNOWN
        assert unknown_a.trust_status == Device.TrustStatus.UNKNOWN
        assert pending_b.trust_status == Device.TrustStatus.PENDING_REVIEW

    def test_acknowledge_and_retry_alert_delivery(
        self, auth_client, django_capture_on_commit_callbacks
    ):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent,
            mac="02:aa:bb:cc:dd:99",
            trust_status=Device.TrustStatus.UNKNOWN,
            last_ip="192.168.1.99",
            first_seen_at=now,
            last_seen_at=now,
        )
        alert = Alert.objects.create(
            agent=agent,
            device=device,
            delivery_status=Alert.DeliveryStatus.FAILED,
            last_error="Temporary timeout",
        )

        # Acknowledge sets acknowledged_at
        ack = auth_client.post(reverse("alert-acknowledge", args=[alert.id]))
        assert ack.status_code == 302
        alert.refresh_from_db()
        assert alert.acknowledged_at is not None

        # Retry failed alert resets status to pending, clears error, and enqueues on commit
        with patch("monitoring.tasks.deliver_alert.delay") as mock_delay:
            with django_capture_on_commit_callbacks(execute=True):
                retry_resp = auth_client.post(reverse("alert-retry", args=[alert.id]))
            assert retry_resp.status_code == 302
            mock_delay.assert_called_once_with(str(alert.id))

        alert.refresh_from_db()
        assert alert.delivery_status == Alert.DeliveryStatus.PENDING
        assert alert.last_error == ""

        # Retrying an already-sent alert is a safe no-op
        alert.delivery_status = Alert.DeliveryStatus.SENT
        alert.save(update_fields=["delivery_status"])
        with patch("monitoring.tasks.deliver_alert.delay") as mock_delay:
            with django_capture_on_commit_callbacks(execute=True):
                auth_client.post(reverse("alert-retry", args=[alert.id]))
            mock_delay.assert_not_called()
