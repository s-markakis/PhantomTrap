"""
Alert System
Multi-channel alerting for honeypot events
"""

import asyncio
import aiosmtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any
import json
import requests
from datetime import datetime
from core.manager import ThreatLevel
from core.sanitize import escape_control

from core.timeutil import utcnow


class AlertSystem:
    """
    Multi-channel alert system
    Supports: Console, File, Email, Telegram, Webhook
    """

    def __init__(self, config: Dict[str, Any], logger):
        """
        Initialize alert system

        Args:
            config: Alert configuration
            logger: Logger instance
        """
        self.config = config
        self.logger = logger
        self.enabled = config.get("enabled", True)
        self.min_threat_level = config.get("min_threat_level", 3)

        # Alert channels
        self.channels = config.get("channels", {})

        # Alert statistics
        self.stats = {
            "total_alerts": 0,
            "alerts_by_level": {
                "INFO": 0,
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
                "CRITICAL": 0,
            },
        }

        self.logger.info("Alert system initialized")

    async def send_alert(
        self, message: str, threat_level: ThreatLevel, metadata: Dict = None
    ):
        """
        Send alert through configured channels

        Args:
            message: Alert message
            threat_level: Severity level
            metadata: Additional context
        """
        if not self.enabled:
            return

        # Check if meets minimum threshold
        if threat_level.value < self.min_threat_level:
            return

        # Update statistics
        self.stats["total_alerts"] += 1
        level_name = threat_level.name
        self.stats["alerts_by_level"][level_name] += 1

        # Prepare alert data
        alert_data = {
            "timestamp": utcnow().isoformat(),
            "message": message,
            "level": level_name,
            "metadata": metadata or {},
        }

        # Send to all enabled channels
        tasks = []

        if self.channels.get("console", {}).get("enabled", True):
            tasks.append(self._alert_console(alert_data))

        if self.channels.get("file", {}).get("enabled", False):
            tasks.append(self._alert_file(alert_data))

        if self.channels.get("email", {}).get("enabled", False):
            tasks.append(self._alert_email(alert_data))

        if self.channels.get("telegram", {}).get("enabled", False):
            tasks.append(self._alert_telegram(alert_data))

        if self.channels.get("webhook", {}).get("enabled", False):
            tasks.append(self._alert_webhook(alert_data))

        # Execute all alerts concurrently
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _alert_console(self, alert_data: Dict):
        """Print alert to console with colors"""
        level = alert_data["level"]
        message = alert_data["message"]
        timestamp = alert_data["timestamp"]

        # Color codes
        colors = {
            "INFO": "\033[94m",  # Blue
            "LOW": "\033[92m",  # Green
            "MEDIUM": "\033[93m",  # Yellow
            "HIGH": "\033[91m",  # Red
            "CRITICAL": "\033[95m",  # Magenta
        }
        reset = "\033[0m"

        color = colors.get(level, "")

        print(f"{color}[ALERT {level}]{reset} {timestamp} - {escape_control(message)}")

    async def _alert_file(self, alert_data: Dict):
        """Write alert to file"""
        try:
            file_config = self.channels.get("file", {})
            filepath = file_config.get("path", "data/alerts.log")

            with open(filepath, "a") as f:
                f.write(json.dumps(alert_data) + "\n")

        except Exception as e:
            self.logger.error(f"File alert failed: {e}")

    async def _alert_email(self, alert_data: Dict):
        """Send email alert"""
        try:
            email_config = self.channels.get("email", {})

            # Create message
            msg = MIMEMultipart()
            msg["From"] = email_config.get("username")
            msg["To"] = ", ".join(email_config.get("to_addresses", []))
            msg["Subject"] = f"[{alert_data['level']}] Honeypot Alert"

            # Email body
            body = f"""
Honeypot Alert
==============

Level: {alert_data['level']}
Time: {alert_data['timestamp']}

Message:
{alert_data['message']}

Metadata:
{json.dumps(alert_data['metadata'], indent=2)}
"""

            msg.attach(MIMEText(body, "plain"))

            # Send email
            await aiosmtplib.send(
                msg,
                hostname=email_config.get("smtp_server"),
                port=email_config.get("smtp_port", 587),
                username=email_config.get("username"),
                password=email_config.get("password"),
                start_tls=True,
            )

            self.logger.debug(f"Email alert sent to {msg['To']}")

        except Exception as e:
            self.logger.error(f"Email alert failed: {e}")

    async def _alert_telegram(self, alert_data: Dict):
        """Send Telegram alert"""
        try:
            telegram_config = self.channels.get("telegram", {})
            bot_token = telegram_config.get("bot_token")
            chat_id = telegram_config.get("chat_id")

            if not bot_token or not chat_id:
                return

            # Format message with emojis
            emoji = {
                "INFO": "ℹ️",
                "LOW": "🟢",
                "MEDIUM": "🟡",
                "HIGH": "🔴",
                "CRITICAL": "🚨",
            }

            message = (
                f"{emoji.get(alert_data['level'], '⚠️')} {alert_data['level']} ALERT\n\n"
            )
            message += f"{alert_data['message']}\n\n"
            message += f"Time: {alert_data['timestamp']}"

            # Send via Telegram Bot API
            url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

            # Plain text: a stray _ or * in an attacker's command is invalid
            # Markdown, and Telegram would reject the whole alert.
            await self._post_json(url, {"chat_id": chat_id, "text": message})

            self.logger.debug("Telegram alert sent")

        except Exception as e:
            # Type only: the message can contain the URL, and with it the token.
            self.logger.error(f"Telegram alert failed: {type(e).__name__}")

    async def _alert_webhook(self, alert_data: Dict):
        """Send webhook alert"""
        try:
            webhook_config = self.channels.get("webhook", {})
            url = webhook_config.get("url")

            if not url:
                return

            await self._post_json(url, alert_data)

            self.logger.debug("Webhook alert sent")

        except Exception as e:
            # Type only: webhook URLs usually carry a secret.
            self.logger.error(f"Webhook alert failed: {type(e).__name__}")

    @staticmethod
    async def _post_json(url: str, payload: Dict):
        """POST ``payload`` as JSON off the event loop; raise unless accepted."""

        def post():
            requests.post(url, json=payload, timeout=10).raise_for_status()

        await asyncio.get_running_loop().run_in_executor(None, post)

    def get_statistics(self) -> Dict[str, Any]:
        """Get alert statistics"""
        return self.stats.copy()


if __name__ == "__main__":
    # Test alert system
    import logging

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("AlertSystem")

    config = {
        "enabled": True,
        "min_threat_level": 0,
        "channels": {
            "console": {"enabled": True},
            "file": {"enabled": True, "path": "test_alerts.log"},
        },
    }

    async def test():
        alerts = AlertSystem(config, logger)

        # Test different levels
        await alerts.send_alert("Test INFO alert", ThreatLevel.INFO)
        await alerts.send_alert("Test LOW alert", ThreatLevel.LOW)
        await alerts.send_alert("Test MEDIUM alert", ThreatLevel.MEDIUM)
        await alerts.send_alert("Test HIGH alert", ThreatLevel.HIGH)
        await alerts.send_alert(
            "Test CRITICAL alert",
            ThreatLevel.CRITICAL,
            metadata={"source_ip": "1.2.3.4"},
        )

        print("\nStatistics:", alerts.get_statistics())

    asyncio.run(test())
