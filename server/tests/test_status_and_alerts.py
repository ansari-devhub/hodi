"""Step 4 tests: computed presence status, Celery on_commit dispatch, and alert backends."""

import importlib
import json
import smtplib
import urllib.error
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import decouple
import pytest
from celery.exceptions import Retry
from decouple import Config, RepositoryEmpty, UndefinedValueError
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from kombu.exceptions import OperationalError as KombuOperationalError

import hodi.settings as hodi_settings
from monitoring.models import Agent, Alert, Device
from monitoring.services import ingest_scan
from monitoring.status import (
    AgentStatus,
    PresenceStatus,
    compute_agent_status,
    compute_device_presence,
    get_presence_thresholds,
)
from monitoring.tasks import deliver_alert


def _make_agent_and_device(
    *,
    last_received_at: datetime | None,
    last_scanned_at: datetime | None,
    device_last_seen_at: datetime,
) -> tuple[Agent, Device]:
    agent, _ = Agent.objects.create_with_api_key(f"agent-{uuid.uuid4().hex[:8]}")
    agent.last_received_at = last_received_at
    agent.last_scanned_at = last_scanned_at
    agent.save(update_fields=["last_received_at", "last_scanned_at"])

    device = Device.objects.create(
        agent=agent,
        mac="02:aa:bb:cc:dd:ee",
        last_ip="192.168.1.42",
        first_seen_at=device_last_seen_at,
        last_seen_at=device_last_seen_at,
    )
    return agent, device


@pytest.mark.django_db
class TestComputedPresenceStatus:
    def test_never_seen_agent_marks_devices_unknown(self):
        now = datetime.now(UTC)
        agent, device = _make_agent_and_device(
            last_received_at=None,
            last_scanned_at=None,
            device_last_seen_at=now,
        )

        assert compute_agent_status(agent, now=now) == AgentStatus.NEVER_SEEN
        assert compute_device_presence(device, agent=agent, now=now) == PresenceStatus.UNKNOWN

    def test_silent_agent_marks_device_unknown_even_if_unseen_longer_than_5_minutes(self):
        now = datetime.now(UTC)
        ten_min_ago = now - timedelta(minutes=10)
        four_min_ago = now - timedelta(minutes=4)  # > 3 min silent threshold
        agent, device = _make_agent_and_device(
            last_received_at=four_min_ago,
            last_scanned_at=four_min_ago,
            device_last_seen_at=ten_min_ago,
        )

        assert compute_agent_status(agent, now=now) == AgentStatus.SILENT
        assert compute_device_presence(device, agent=agent, now=now) == PresenceStatus.UNKNOWN

    def test_active_agent_exact_boundaries_for_online_and_offline(self):
        now = datetime.now(UTC)
        # Exactly at 180s silence boundary -> still ONLINE (strictly > 180s is silent)
        agent, device_online = _make_agent_and_device(
            last_received_at=now - timedelta(seconds=180),
            last_scanned_at=now - timedelta(seconds=180),
            device_last_seen_at=now - timedelta(seconds=300),  # total unseen = 120s + 180s = 300s
        )
        assert compute_agent_status(agent, now=now) == AgentStatus.ONLINE
        assert compute_device_presence(device_online, agent=agent, now=now) == PresenceStatus.ONLINE

        # 1 second past 5-minute offline threshold -> OFFLINE
        device_offline = Device.objects.create(
            agent=agent,
            mac="02:aa:bb:cc:dd:ff",
            last_ip="192.168.1.43",
            first_seen_at=now - timedelta(seconds=301),
            last_seen_at=now - timedelta(seconds=301),
        )
        assert (
            compute_device_presence(device_offline, agent=agent, now=now) == PresenceStatus.OFFLINE
        )

    def test_clock_skew_behind_server_does_not_falsely_mark_fresh_device_offline(self):
        server_now = datetime.now(UTC)
        # Laptop clock is 10 minutes behind the server clock
        laptop_now = server_now - timedelta(minutes=10)

        agent, device = _make_agent_and_device(
            last_received_at=server_now - timedelta(seconds=30),
            last_scanned_at=laptop_now,
            device_last_seen_at=laptop_now,
        )

        assert compute_device_presence(device, agent=agent, now=server_now) == PresenceStatus.ONLINE

    @pytest.mark.parametrize(
        ("silent_sec", "offline_sec"),
        [
            (300, 300),
            (360, 300),
            (0, 300),
            (-10, 300),
        ],
    )
    def test_invalid_presence_thresholds_fail_fast(self, settings, silent_sec, offline_sec):
        settings.AGENT_SILENT_AFTER_SECONDS = silent_sec
        settings.DEVICE_OFFLINE_AFTER_SECONDS = offline_sec

        with pytest.raises(ImproperlyConfigured):
            get_presence_thresholds()


@pytest.mark.django_db
class TestOnCommitAlertDispatch:
    def test_post_baseline_new_mac_dispatches_celery_task_only_on_commit(
        self, django_capture_on_commit_callbacks
    ):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)

        with patch("monitoring.tasks.deliver_alert.delay") as mock_delay:
            # Baseline scan: must NOT enqueue any Celery task
            with django_capture_on_commit_callbacks(execute=True):
                ingest_scan(
                    agent=agent,
                    scan_id=uuid.uuid4(),
                    scanned_at=now,
                    devices=[{"mac": "02:00:00:00:00:01", "ip": "192.168.1.10"}],
                )
            mock_delay.assert_not_called()

            # Post-baseline scan with new MAC: MUST enqueue on commit
            with django_capture_on_commit_callbacks(execute=True):
                ingest_scan(
                    agent=agent,
                    scan_id=uuid.uuid4(),
                    scanned_at=now + timedelta(seconds=60),
                    devices=[{"mac": "02:00:00:00:00:02", "ip": "192.168.1.99"}],
                )
            alert = Alert.objects.get(agent=agent, device__mac="02:00:00:00:00:02")
            mock_delay.assert_called_once_with(str(alert.id))

    def test_rolled_back_transaction_never_enqueues_alert(self, django_capture_on_commit_callbacks):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)
        ingest_scan(
            agent=agent,
            scan_id=uuid.uuid4(),
            scanned_at=now,
            devices=[{"mac": "02:00:00:00:00:01", "ip": "192.168.1.10"}],
        )

        with patch("monitoring.tasks.deliver_alert.delay") as mock_delay:
            with django_capture_on_commit_callbacks(execute=True):
                try:
                    with transaction.atomic():
                        ingest_scan(
                            agent=agent,
                            scan_id=uuid.uuid4(),
                            scanned_at=now + timedelta(seconds=60),
                            devices=[{"mac": "02:00:00:00:00:09", "ip": "192.168.1.99"}],
                        )
                        raise RuntimeError("simulated crash before commit")
                except RuntimeError:
                    pass

            mock_delay.assert_not_called()

    def test_redis_broker_outage_does_not_fail_scan_ingestion(
        self, django_capture_on_commit_callbacks
    ):
        agent, _ = Agent.objects.create_with_api_key("home-laptop")
        now = datetime.now(UTC)
        ingest_scan(
            agent=agent,
            scan_id=uuid.uuid4(),
            scanned_at=now,
            devices=[{"mac": "02:00:00:00:00:01", "ip": "192.168.1.10"}],
        )

        with patch(
            "monitoring.tasks.deliver_alert.delay",
            side_effect=KombuOperationalError("Connection refused to Redis"),
        ):
            with django_capture_on_commit_callbacks(execute=True):
                result = ingest_scan(
                    agent=agent,
                    scan_id=uuid.uuid4(),
                    scanned_at=now + timedelta(seconds=60),
                    devices=[{"mac": "02:00:00:00:00:08", "ip": "192.168.1.88"}],
                )

        assert result.alerts_created == 1
        alert = Alert.objects.get(agent=agent, device__mac="02:00:00:00:00:08")
        assert alert.delivery_status == Alert.DeliveryStatus.PENDING


@pytest.mark.django_db
class TestDeliverAlertTaskAndBackends:
    def _create_pending_alert(self) -> Alert:
        agent, _ = Agent.objects.create_with_api_key(f"home-{uuid.uuid4().hex[:6]}")
        now = datetime.now(UTC)
        device = Device.objects.create(
            agent=agent,
            mac="02:de:ad:be:ef:01",
            trust_status=Device.TrustStatus.UNKNOWN,
            last_ip="192.168.1.77",
            first_seen_at=now,
            last_seen_at=now,
        )
        return Alert.objects.create(
            agent=agent,
            device=device,
            alert_type=Alert.AlertType.NEW_DEVICE,
            delivery_status=Alert.DeliveryStatus.PENDING,
        )

    def test_log_backend_marks_alert_sent_and_is_idempotent(self, settings, caplog):
        settings.ALERT_BACKEND = "log"
        alert = self._create_pending_alert()

        with caplog.at_level("WARNING"):
            result1 = deliver_alert.run(str(alert.id))

        assert result1 == "sent"
        alert.refresh_from_db()
        assert alert.delivery_status == Alert.DeliveryStatus.SENT
        assert alert.delivered_at is not None
        assert alert.last_error == ""
        assert "02:de:ad:be:ef:01" in caplog.text

        # Second execution (e.g. ACKS_LATE redelivery) is a no-op
        delivered_ts = alert.delivered_at
        result2 = deliver_alert.run(str(alert.id))
        assert result2 == "already_sent"
        alert.refresh_from_db()
        assert alert.delivered_at == delivered_ts

    def test_missing_alert_id_returns_cleanly(self):
        result = deliver_alert.run(str(uuid.uuid4()))

        assert result == "missing"

    def test_email_backend_sends_notification_and_marks_sent(self, settings, mailoutbox):
        settings.ALERT_BACKEND = "email"
        settings.ALERT_EMAIL_TO = ["owner@example.com"]
        settings.DEFAULT_FROM_EMAIL = "hodi@home.arpa"
        alert = self._create_pending_alert()

        result = deliver_alert.run(str(alert.id))

        assert result == "sent"
        assert len(mailoutbox) == 1
        sent = mailoutbox[0]
        assert sent.to == ["owner@example.com"]
        assert sent.from_email == "hodi@home.arpa"
        assert "02:de:ad:be:ef:01" in sent.subject
        assert "192.168.1.77" in sent.body

    def test_email_backend_without_recipients_fails_permanently_without_retrying(self, settings):
        settings.ALERT_BACKEND = "email"
        settings.ALERT_EMAIL_TO = []
        alert = self._create_pending_alert()

        result = deliver_alert.run(str(alert.id))

        assert result == "failed"
        alert.refresh_from_db()
        assert alert.delivery_status == Alert.DeliveryStatus.FAILED
        assert "ALERT_EMAIL_TO" in alert.last_error

    def test_email_smtp_failure_triggers_retry_then_marks_failed_when_exhausted(self, settings):
        settings.ALERT_BACKEND = "email"
        settings.ALERT_EMAIL_TO = ["owner@example.com"]
        alert = self._create_pending_alert()

        with patch(
            "monitoring.notifications.send_mail",
            side_effect=smtplib.SMTPConnectError(421, b"Service temporarily unavailable"),
        ):
            # Attempt 0: retries instead of failing permanently
            with patch.object(deliver_alert, "retry", side_effect=Retry()) as mock_retry:
                with pytest.raises(Retry):
                    deliver_alert.run(str(alert.id))
                mock_retry.assert_called_once()
                alert.refresh_from_db()
                assert alert.delivery_status == Alert.DeliveryStatus.PENDING
                assert "Email delivery failed" in alert.last_error

            # Final attempt (retries == max_retries): marks FAILED cleanly
            deliver_alert.push_request(retries=deliver_alert.max_retries)
            try:
                result = deliver_alert.run(str(alert.id))
            finally:
                deliver_alert.pop_request()

        assert result == "failed"
        alert.refresh_from_db()
        assert alert.delivery_status == Alert.DeliveryStatus.FAILED

    def test_webhook_backend_posts_json_and_marks_sent(self, settings):
        settings.ALERT_BACKEND = "webhook"
        settings.ALERT_WEBHOOK_URL = "https://ntfy.example.com/hodi-alerts"
        alert = self._create_pending_alert()

        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 200

        with patch("monitoring.notifications.urllib.request.urlopen", return_value=mock_resp) as m:
            result = deliver_alert.run(str(alert.id))

        assert result == "sent"
        req = m.call_args[0][0]
        assert req.full_url == "https://ntfy.example.com/hodi-alerts"
        body = json.loads(req.data.decode("utf-8"))
        assert body["mac"] == "02:de:ad:be:ef:01"
        assert body["ip"] == "192.168.1.77"

    def test_webhook_rejects_non_https_url_in_production_without_retrying(self, settings):
        settings.DEBUG = False
        settings.ALERT_BACKEND = "webhook"
        settings.ALERT_WEBHOOK_URL = "http://insecure.example.com/hook"
        alert = self._create_pending_alert()

        result = deliver_alert.run(str(alert.id))

        assert result == "failed"
        alert.refresh_from_db()
        assert alert.delivery_status == Alert.DeliveryStatus.FAILED
        assert "https" in alert.last_error

    def test_webhook_transient_http_500_retries(self, settings):
        settings.ALERT_BACKEND = "webhook"
        settings.ALERT_WEBHOOK_URL = "https://hooks.example.com/hodi"
        alert = self._create_pending_alert()

        err = urllib.error.HTTPError(
            url="https://hooks.example.com/hodi",
            code=503,
            msg="Service Unavailable",
            hdrs=None,
            fp=None,
        )
        with patch("monitoring.notifications.urllib.request.urlopen", side_effect=err):
            with patch.object(deliver_alert, "retry", side_effect=Retry()) as mock_retry:
                with pytest.raises(Retry):
                    deliver_alert.run(str(alert.id))
                mock_retry.assert_called_once()
                alert.refresh_from_db()
                assert alert.delivery_status == Alert.DeliveryStatus.PENDING
                assert "HTTP 503" in alert.last_error


def test_email_host_password_has_no_default_when_email_auth_is_enabled(monkeypatch):
    monkeypatch.setattr(decouple.config, "config", Config(RepositoryEmpty()))
    for key in (
        "SECRET_KEY",
        "DEBUG",
        "DB_PASSWORD",
        "ALERT_BACKEND",
        "EMAIL_HOST_USER",
        "EMAIL_HOST_PASSWORD",
    ):
        monkeypatch.delenv(key, raising=False)

    monkeypatch.setenv("SECRET_KEY", "test-secret")
    monkeypatch.setenv("DB_PASSWORD", "test-pass")
    monkeypatch.setenv("ALERT_BACKEND", "email")
    monkeypatch.setenv("EMAIL_HOST_USER", "alerts@example.com")

    with pytest.raises(UndefinedValueError):
        importlib.reload(hodi_settings)
