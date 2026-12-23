"""Alert delivery: what reaches the wire, and what stays out of the log."""

import logging
from unittest import mock

import pytest

from analysis.alert_system import AlertSystem
from core.manager import ThreatLevel

TOKEN = "123456:FAKE-token-for-tests"


def _alerts(**channels):
    config = {"enabled": True, "min_threat_level": 0, "channels": channels}
    return AlertSystem(config, logging.getLogger("test-alerts"))


@pytest.mark.asyncio
async def test_webhook_posts_the_alert_as_json():
    alerts = _alerts(webhook={"enabled": True, "url": "https://hooks.example/x"})
    with mock.patch("analysis.alert_system.requests.post") as post:
        await alerts.send_alert("hello", ThreatLevel.HIGH)
    (url,), kwargs = post.call_args
    assert url == "https://hooks.example/x"
    assert kwargs["json"]["message"] == "hello"
    assert kwargs["timeout"] > 0


@pytest.mark.asyncio
async def test_telegram_sends_plain_text():
    """Attacker text with a stray _ or * makes Telegram reject Markdown."""
    alerts = _alerts(telegram={"enabled": True, "bot_token": TOKEN, "chat_id": "1"})
    with mock.patch("analysis.alert_system.requests.post") as post:
        await alerts.send_alert("cat /tmp/a_b*c", ThreatLevel.HIGH)
    payload = post.call_args.kwargs["json"]
    assert "cat /tmp/a_b*c" in payload["text"]
    assert "parse_mode" not in payload


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["exception", "http-error"])
async def test_failed_delivery_is_logged_without_the_token(caplog, how):
    alerts = _alerts(telegram={"enabled": True, "bot_token": TOKEN, "chat_id": "1"})
    error = RuntimeError(f"https://api.telegram.org/bot{TOKEN}/sendMessage failed")
    with mock.patch("analysis.alert_system.requests.post") as post:
        if how == "exception":
            post.side_effect = error
        else:
            post.return_value.raise_for_status.side_effect = error
        await alerts.send_alert("x", ThreatLevel.HIGH)
    assert "Telegram alert failed" in caplog.text
    assert TOKEN not in caplog.text
