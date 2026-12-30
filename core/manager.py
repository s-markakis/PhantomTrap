"""
Advanced Honeypot Network - Core Framework
Main orchestrator for distributed honeypot system

Features:
- Multi-service honeypots (SSH, HTTP, SMB, RDP, MySQL, etc.)
- AI-powered threat analysis
- Real-time alerting
- Threat intelligence integration
- Automatic signature generation
- Session database with SQLite
- Session correlation and behavioral fingerprinting
- Real-time web dashboard with WebSocket
"""

import asyncio
import logging
import json
import os
import signal
import sys
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional, Any
from enum import Enum
import uuid

# `python3 core/manager.py` puts core/ on sys.path, not the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.crypto import EncryptionError, QsafeEncryptor, resolve_config_secrets
from core.sanitize import escape_control
from core.timeutil import utcnow


# In-memory caps so a long-running honeypot under sustained attack does
# not grow without bound. Persisted history still lives in the database.
SESSION_HISTORY_MAX = 5_000
UNIQUE_ATTACKERS_MAX = 100_000


class HoneypotType(Enum):
    """Types of honeypots"""

    SSH = "ssh"
    HTTP = "http"
    HTTPS = "https"
    SMB = "smb"
    RDP = "rdp"
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    MONGODB = "mongodb"
    REDIS = "redis"
    FTP = "ftp"
    TELNET = "telnet"
    SMTP = "smtp"


class ThreatLevel(Enum):
    """Threat severity levels"""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class AttackerType(Enum):
    """Attacker classification"""

    SCRIPT_KIDDIE = "script_kiddie"
    AUTOMATED_BOT = "automated_bot"
    PROFESSIONAL = "professional"
    APT_GROUP = "apt_group"
    RESEARCHER = "researcher"
    UNKNOWN = "unknown"


class HoneypotSession:
    """Represents an attack session"""

    def __init__(
        self, source_ip: str, source_port: int, target_service: str, target_port: int
    ):
        self.session_id = str(uuid.uuid4())
        self.timestamp = utcnow()
        self.source_ip = source_ip
        self.source_port = source_port
        self.target_service = target_service
        self.target_port = target_port

        # Session data
        self.credentials_attempted = []
        self.commands_executed = []
        self.files_downloaded = []
        self.malware_samples = []
        self.c2_servers = []

        # Analysis results
        self.geolocation = {}
        self.attacker_type = AttackerType.UNKNOWN
        self.threat_level = ThreatLevel.INFO
        self.threat_score = 0

        # Metadata
        self.duration = 0
        self.successful_auth = False
        self.auth_details = {}
        self.tags = []

    def to_dict(self) -> Dict[str, Any]:
        """Convert session to dictionary"""
        return {
            "session_id": self.session_id,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "target_service": self.target_service,
            "target_port": self.target_port,
            "credentials_attempted": self.credentials_attempted,
            "commands_executed": self.commands_executed,
            "files_downloaded": self.files_downloaded,
            "malware_samples": self.malware_samples,
            "c2_servers": self.c2_servers,
            "geolocation": self.geolocation,
            "attacker_type": self.attacker_type.value,
            "threat_level": self.threat_level.value,
            "threat_score": self.threat_score,
            "duration": self.duration,
            "successful_auth": self.successful_auth,
            "auth_details": self.auth_details,
            "tags": self.tags,
        }


class _SafeFormatter(logging.Formatter):
    """Escapes control characters: most of what is logged here is attacker input."""

    def formatMessage(self, record):
        record.message = escape_control(record.message)
        return super().formatMessage(record)


class HoneypotManager:
    """
    Main honeypot management system
    Orchestrates multiple honeypots and coordinates analysis
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.honeypots = {}
        self.active_sessions = {}
        # Bounded ring buffer of recent sessions; total count tracked separately.
        self.session_history = deque(maxlen=SESSION_HISTORY_MAX)
        self._total_sessions = 0

        # Components (will be initialized)
        self.threat_analyzer = None
        self.alert_system = None
        self.intelligence_feed = None
        self.signature_generator = None
        self.encryptor = QsafeEncryptor(config.get("encryption"))

        # New components
        self.database = None
        self.correlator = None
        self.fingerprinter = None
        self.dashboard = None
        self.system_profile = None
        self.rate_limiter = None

        # Connection tracker: (ip, service) -> session_id
        self.connection_tracker: Dict[tuple, str] = {}

        # Dashboard event queue
        self.dashboard_event_queue: asyncio.Queue = asyncio.Queue()

        # Statistics
        self.stats = {
            "total_connections": 0,
            "total_attacks": 0,
            "malware_captured": 0,
            "unique_attackers": set(),
            "services_targeted": {},
        }

        # Setup logging
        self._setup_logging()

        self.logger.info("=" * 70)
        self.logger.info("Advanced Honeypot Network - Initializing")
        self.logger.info("=" * 70)

    def _setup_logging(self):
        """Setup logging configuration"""
        # Flat keys are the pre-2.1 layout; the shipped config nests them.
        settings = {**self.config, **self.config.get("logging", {})}
        log_level = getattr(logging, settings.get("log_level", "INFO"))
        log_file = settings.get("log_file", "honeypot.log")
        os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)

        formatter = _SafeFormatter(
            "[%(asctime)s] %(name)s - %(levelname)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        console_handler = logging.StreamHandler()
        console_handler.setLevel(log_level)
        console_handler.setFormatter(formatter)

        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(log_level)
        file_handler.setFormatter(formatter)

        self.logger = logging.getLogger("HoneypotManager")
        self.logger.setLevel(log_level)
        if not self.logger.handlers:
            self.logger.addHandler(console_handler)
            self.logger.addHandler(file_handler)

    async def initialize(self):
        """Initialize all components"""
        self.logger.info("Initializing honeypot components...")

        # Before anything listens or writes.
        if self.encryptor.enabled:
            self.encryptor.check()
            self.logger.info(
                f"Artifacts are sealed to {len(self.encryptor.recipients)} key(s)"
            )

        # Load system profile
        try:
            from core.system_profile import load_or_generate

            self.system_profile = load_or_generate()
            self.logger.info(
                f"System profile: {self.system_profile.hostname} "
                f"({self.system_profile.distro_name} {self.system_profile.distro_version})"
            )
        except Exception as e:
            self.logger.warning(f"System profile not available: {e}")

        # Initialize rate limiter
        try:
            from core.rate_limiter import ConnectionRateLimiter

            rl_config = self.config.get("rate_limiting", {})
            self.rate_limiter = ConnectionRateLimiter(
                max_per_minute=rl_config.get("max_per_minute", 30),
                max_per_hour=rl_config.get("max_per_hour", 200),
                max_global_per_minute=rl_config.get("max_global_per_minute", 600),
            )
            self.logger.info("Rate limiter initialized")
        except Exception as e:
            self.logger.warning(f"Rate limiter not available: {e}")

        # Initialize database
        try:
            from core.database import SessionDatabase

            db_path = self.config.get("storage", {}).get(
                "session_database", "data/sessions.db"
            )
            import os

            os.makedirs(os.path.dirname(db_path), exist_ok=True)
            self.database = SessionDatabase(db_path)
            await self.database.initialize()
            self.logger.info("Session database initialized")
        except Exception as e:
            self.logger.warning(f"Database not available: {e}")

        # Load analysis modules
        try:
            from analysis.threat_analyzer import ThreatAnalyzer
            from analysis.alert_system import AlertSystem
            from analysis.intelligence import ThreatIntelligence
            from analysis.signature_gen import SignatureGenerator

            self.threat_analyzer = ThreatAnalyzer(self.logger)
            self.alert_system = AlertSystem(self.config.get("alerts", {}), self.logger)
            self.intelligence_feed = ThreatIntelligence(
                self.config.get("threat_intel", {}), self.logger
            )
            self.signature_generator = SignatureGenerator(self.logger)

            self.logger.info("Analysis components loaded")
        except ImportError as e:
            self.logger.warning(f"Some analysis components not available: {e}")

        # Initialize correlator
        try:
            from analysis.correlator import SessionCorrelator

            corr_config = self.config.get("correlation", {})
            self.correlator = SessionCorrelator(
                time_window_minutes=corr_config.get("time_window_minutes", 60),
                logger=self.logger,
            )
            self.logger.info("Session correlator initialized")
        except Exception as e:
            self.logger.warning(f"Correlator not available: {e}")

        # Initialize behavioral fingerprinter
        try:
            from analysis.behavioral import BehavioralFingerprinter

            self.fingerprinter = BehavioralFingerprinter(logger=self.logger)
            self.logger.info("Behavioral fingerprinter initialized")
        except Exception as e:
            self.logger.warning(f"Fingerprinter not available: {e}")

        # Initialize honeypots
        await self._initialize_honeypots()

        self.logger.info("Honeypot manager initialized successfully")

    async def _initialize_honeypots(self):
        """Initialize configured honeypots"""
        honeypot_configs = self.config.get("honeypots", [])
        for hp_config in honeypot_configs:
            if hp_config.get("enabled", True):
                await self.add_honeypot(hp_config)

    async def add_honeypot(self, config: Dict[str, Any]):
        """Add a new honeypot"""
        hp_type = config.get("type")
        hp_port = config.get("port")
        hp_id = f"{hp_type}_{hp_port}"

        self.logger.info(f"Adding honeypot: {hp_id}")

        try:
            if hp_type == HoneypotType.SSH.value:
                from honeypots.ssh_honeypot import SSHHoneypot

                honeypot = SSHHoneypot(
                    config, self.logger, system_profile=self.system_profile
                )

            elif hp_type == HoneypotType.HTTP.value:
                from honeypots.http_honeypot import HTTPHoneypot

                honeypot = HTTPHoneypot(
                    config, self.logger, system_profile=self.system_profile
                )

            elif hp_type == HoneypotType.MYSQL.value:
                from honeypots.mysql_honeypot import MySQLHoneypot

                honeypot = MySQLHoneypot(
                    config, self.logger, system_profile=self.system_profile
                )

            else:
                self.logger.error(f"Unknown honeypot type: {hp_type}")
                return

            # Register callbacks
            honeypot.on_connection = self._on_connection
            honeypot.on_authentication = self._on_authentication
            honeypot.on_command = self._on_command
            honeypot.on_file_download = self._on_file_download

            # Register session end callback if supported
            if hasattr(honeypot, "on_session_end"):
                honeypot.on_session_end = self.end_session

            self.honeypots[hp_id] = honeypot
            self.logger.info(f"{hp_id} honeypot added successfully")

        except Exception as e:
            self.logger.error(f"Failed to add honeypot {hp_id}: {e}")

    async def start(self):
        """Start all honeypots and dashboard"""
        self.logger.info("Starting all honeypots...")

        tasks = []
        for hp_id, honeypot in self.honeypots.items():
            self.logger.info(f"Starting {hp_id}...")
            task = asyncio.create_task(honeypot.start())
            tasks.append(task)

        results = await asyncio.gather(*tasks, return_exceptions=True)
        running = 0
        for hp_id, result in zip(self.honeypots, results):
            if isinstance(result, Exception):
                self.logger.error(f"{hp_id} is not running: {result}")
            else:
                running += 1
        if not running:
            raise RuntimeError("No honeypot could be started")

        # Start dashboard if enabled
        dashboard_config = self.config.get("dashboard", {})
        if dashboard_config.get("enabled", False):
            try:
                from dashboard.server import DashboardServer

                self.dashboard = DashboardServer(
                    dashboard_config, database=self.database, logger=self.logger
                )
                await self.dashboard.start()
            except Exception as e:
                self.logger.error(f"Failed to start dashboard: {e}")

        # Start periodic campaign detection
        if self.correlator:
            asyncio.create_task(self._periodic_campaign_detection())

        self.logger.info("=" * 70)
        self.logger.info(f"Honeypots running: {running} of {len(self.honeypots)}")
        self.logger.info("=" * 70)

    async def stop(self):
        """Stop all honeypots"""
        self.logger.info("Stopping all honeypots...")
        # Score and save whoever is still connected before anything goes away.
        for session_id in list(self.active_sessions):
            await self.end_session(session_id)
        for hp_id, honeypot in self.honeypots.items():
            try:
                # Python 3.12+ servers wait for open connections to finish.
                await asyncio.wait_for(honeypot.stop(), timeout=5)
            except Exception as e:
                self.logger.warning(f"{hp_id} did not stop cleanly: {e!r}")
        if self.dashboard:
            await self.dashboard.stop()
        if self.intelligence_feed and hasattr(self.intelligence_feed, "close"):
            await self.intelligence_feed.close()
        if self.database:
            await self.database.close()
            if self.encryptor.enabled:
                await self._backup_database()
        self.logger.info("All honeypots stopped")

    async def _backup_database(self):
        """Leave a sealed copy of the session database, safe to take off the box."""
        storage = self.config.get("storage", {})
        directory = storage.get("backup_directory", "data/backups")
        name = f"sessions-{utcnow():%Y%m%dT%H%M%SZ}.db"
        try:
            with open(storage.get("session_database", "data/sessions.db"), "rb") as f:
                data = f.read()
            os.makedirs(directory, exist_ok=True)
            path = await self.encryptor.seal_to_file(
                data, os.path.join(directory, name)
            )
            self.logger.info(f"Sealed database backup: {path}")
        except (OSError, EncryptionError) as e:
            self.logger.error(f"No database backup: {e}")

    async def _on_connection(self, session: HoneypotSession):
        """Handle new connection. Returns False if it must be dropped."""
        # Rate limiting
        if self.rate_limiter and not self.rate_limiter.is_allowed(session.source_ip):
            self.logger.debug(f"Rate limited: {session.source_ip}")
            return False

        self.logger.info(
            f"New connection: {session.source_ip}:{session.source_port} -> "
            f"{session.target_service}:{session.target_port}"
        )

        # Update statistics
        self.stats["total_connections"] += 1
        unique = self.stats["unique_attackers"]
        if session.source_ip in unique or len(unique) < UNIQUE_ATTACKERS_MAX:
            unique.add(session.source_ip)
        self.stats["services_targeted"][session.target_service] = (
            self.stats["services_targeted"].get(session.target_service, 0) + 1
        )

        # Store session
        self.active_sessions[session.session_id] = session

        # Track connection
        self.connection_tracker[(session.source_ip, session.target_service)] = (
            session.session_id
        )

        # Enrich with geolocation
        if self.intelligence_feed:
            session.geolocation = await self.intelligence_feed.get_geolocation(
                session.source_ip
            )

        # Check threat intelligence
        if self.intelligence_feed:
            threat_info = await self.intelligence_feed.check_ip(session.source_ip)
            if threat_info.get("is_malicious"):
                session.tags.append("known_malicious")
                session.threat_level = ThreatLevel.HIGH

        # Push dashboard event
        await self._push_event(
            "new_session",
            {
                "session_id": session.session_id,
                "source_ip": session.source_ip,
                "target_service": session.target_service,
                "target_port": session.target_port,
            },
        )

        return session.session_id

    async def _on_authentication(
        self, session_id: str, username: str, password: str, success: bool
    ):
        """Handle authentication attempt"""
        if session_id not in self.active_sessions:
            return

        session = self.active_sessions[session_id]

        session.credentials_attempted.append(
            {
                "username": username,
                "password": password,
                "success": success,
                "timestamp": utcnow().isoformat(),
            }
        )

        self.logger.info(
            f"Auth attempt [{session_id[:8]}]: {username}:{password} - "
            f"{'SUCCESS' if success else 'FAIL'}"
        )

        if success:
            session.successful_auth = True
            session.auth_details = {"username": username, "password": password}

    async def _on_command(self, session_id: str, command: str):
        """Handle command execution"""
        if session_id not in self.active_sessions:
            return

        session = self.active_sessions[session_id]

        session.commands_executed.append(
            {"command": command, "timestamp": utcnow().isoformat()}
        )

        self.logger.info(f"Command [{session_id[:8]}]: {command}")

        # Analyze command
        if self.threat_analyzer:
            threat_indicators = await self.threat_analyzer.analyze_command(command)

            if threat_indicators:
                session.tags.extend(threat_indicators)
                session.threat_level = ThreatLevel.MEDIUM

                if self.alert_system:
                    await self.alert_system.send_alert(
                        f"Suspicious command from {session.source_ip}: {command}",
                        ThreatLevel.MEDIUM,
                    )

        # Push dashboard event
        await self._push_event(
            "command",
            {
                "session_id": session_id,
                "source_ip": session.source_ip,
                "command": command,
            },
        )

    async def _on_file_download(self, session_id: str, url: str, file_data: bytes):
        """Handle file download"""
        if session_id not in self.active_sessions:
            return

        session = self.active_sessions[session_id]

        import hashlib

        file_hash = hashlib.sha256(file_data).hexdigest()

        self.logger.warning(
            f"Malware downloaded [{session_id[:8]}]: {url} (SHA256: {file_hash})"
        )

        # Recorded before it is stored: the attacker can hang up while the sample
        # is being sealed, and that ends and saves the session.
        download = {
            "url": url,
            "sha256": file_hash,
            "size": len(file_data),
            "timestamp": utcnow().isoformat(),
        }
        session.files_downloaded.append(download)
        session.malware_samples.append(file_hash)
        session.threat_level = ThreatLevel.CRITICAL
        self.stats["malware_captured"] += 1

        malware_path = f"data/malware/{file_hash}"
        os.makedirs(os.path.dirname(malware_path), exist_ok=True)
        try:
            if self.encryptor.enabled:
                malware_path = await self.encryptor.seal_to_file(
                    file_data, malware_path
                )
            else:
                with open(malware_path, "wb") as f:
                    f.write(file_data)
            download["path"] = malware_path
        except EncryptionError as e:
            self.logger.error(f"Sample {file_hash} not stored: {e}")

        if self.threat_analyzer:
            malware_info = await self.threat_analyzer.analyze_malware(
                file_data, file_hash
            )
            if malware_info:
                session.tags.append(f"malware:{malware_info.get('family', 'unknown')}")

        if self.signature_generator:
            signature = await self.signature_generator.generate_yara_rule(
                file_data, file_hash
            )
            if signature:
                os.makedirs("data/signatures", exist_ok=True)
                with open(f"data/signatures/{file_hash}.yar", "w") as f:
                    f.write(signature)

        if self.alert_system:
            await self.alert_system.send_alert(
                f"MALWARE CAPTURED from {session.source_ip}: {url}",
                ThreatLevel.CRITICAL,
            )

    async def end_session(self, session_id: str):
        """End an active session"""
        if session_id not in self.active_sessions:
            return

        session = self.active_sessions[session_id]
        session.duration = (utcnow() - session.timestamp).total_seconds()

        # Classify attacker
        if self.threat_analyzer:
            session.attacker_type = await self.threat_analyzer.classify_attacker(
                session
            )
            session.threat_score = await self.threat_analyzer.calculate_threat_score(
                session
            )

            # C2 detection
            c2_result = await self.threat_analyzer.detect_c2_patterns(session)
            if c2_result:
                session.tags.append(f"c2:{c2_result}")

        # Session correlation
        if self.correlator:
            self.correlator.correlate_session(session.to_dict())

        # Behavioral fingerprinting
        if self.fingerprinter:
            profile = self.fingerprinter.fingerprint_session(session.to_dict())

            # Update attacker profile in DB
            if self.database and profile:
                await self.database.update_attacker_profile(
                    session.source_ip,
                    {
                        "total_sessions": profile.session_count,
                        "services_targeted": profile.services_targeted,
                        "threat_score_avg": session.threat_score,
                        "attacker_type": profile.tool_identification,
                        "geolocation": session.geolocation,
                        "behavioral_fingerprint": profile.to_dict(),
                        "tags": session.tags,
                    },
                )

        # Move to history (ring buffer); keep an exact lifetime count.
        self.session_history.append(session)
        self._total_sessions += 1
        del self.active_sessions[session_id]

        # Clean up connection tracker
        key = (session.source_ip, session.target_service)
        self.connection_tracker.pop(key, None)

        if session.threat_score >= 7:
            self.stats["total_attacks"] += 1

        self.logger.info(
            f"Session ended [{session_id[:8]}]: "
            f"Duration={session.duration:.0f}s, "
            f"ThreatScore={session.threat_score}/10, "
            f"Type={session.attacker_type.value}"
        )

        # Save session to database
        await self._save_session(session)

        # Push dashboard event
        await self._push_event(
            "session_end",
            {
                "session_id": session_id,
                "source_ip": session.source_ip,
                "target_service": session.target_service,
                "threat_score": session.threat_score,
                "duration": session.duration,
                "attacker_type": session.attacker_type.value,
            },
        )

    async def _save_session(self, session: HoneypotSession):
        """Save session to the database, and optionally a per-session JSON file."""
        session_dict = session.to_dict()

        # Save to database
        if self.database:
            try:
                await self.database.save_session(session_dict)
            except Exception as e:
                self.logger.error(f"Failed to save session to DB: {e}")

        # Optional per-session JSON dump. Off by default: the database already
        # holds every session, and under sustained attack one file per session
        # would grow data/sessions/ without bound (inode exhaustion). Enable
        # via storage.json_session_backup for ad-hoc inspection.
        if self.config.get("storage", {}).get("json_session_backup", False):
            os.makedirs("data/sessions", exist_ok=True)
            session_file = f"data/sessions/{session.session_id}.json"
            with open(session_file, "w") as f:
                json.dump(session_dict, f, indent=2)

    async def _push_event(self, event_type: str, data: Dict):
        """Push event to dashboard WebSocket."""
        if self.dashboard:
            try:
                await self.dashboard.push_event(event_type, data)
            except Exception:
                pass

    async def _periodic_campaign_detection(self):
        """Run campaign detection every 5 minutes."""
        while True:
            await asyncio.sleep(300)
            try:
                if self.correlator:
                    campaigns = self.correlator.detect_campaigns()
                    for campaign in campaigns:
                        if self.database:
                            await self.database.save_campaign(campaign)
                        self.logger.info(
                            f"Campaign detected: {campaign.get('name', 'unknown')}"
                        )
            except Exception as e:
                self.logger.error(f"Campaign detection error: {e}")

    def get_statistics(self) -> Dict[str, Any]:
        """Get honeypot statistics"""
        return {
            "total_connections": self.stats["total_connections"],
            "total_attacks": self.stats["total_attacks"],
            "malware_captured": self.stats["malware_captured"],
            "unique_attackers": len(self.stats["unique_attackers"]),
            "services_targeted": self.stats["services_targeted"],
            "active_sessions": len(self.active_sessions),
            "total_sessions": self._total_sessions,
            "honeypots_running": len(self.honeypots),
        }


def _resolve_config_path() -> str:
    """Locate the config file regardless of the current working directory.

    Order: explicit CLI argument, then the repo's config/ directory.
    """
    if len(sys.argv) > 1:
        return sys.argv[1]
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(repo_root, "config", "honeypot_config.json")


async def main():
    """Main entry point"""
    config_path = _resolve_config_path()
    if not os.path.isfile(config_path):
        print(f"[!] Config file not found: {config_path}", file=sys.stderr)
        sys.exit(1)

    with open(config_path, "r") as f:
        config = json.load(f)

    try:
        manager = HoneypotManager(resolve_config_secrets(config))
        await manager.initialize()
    except EncryptionError as e:
        sys.exit(f"[!] encryption: {e}")

    shutdown = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, shutdown.set)
        except NotImplementedError:  # Windows
            pass

    try:
        await manager.start()
        while not shutdown.is_set():
            try:
                await asyncio.wait_for(shutdown.wait(), timeout=60)
                break
            except asyncio.TimeoutError:
                pass
            stats = manager.get_statistics()
            print(
                f"\n[Stats] Connections: {stats['total_connections']}, "
                f"Attacks: {stats['total_attacks']}, "
                f"Malware: {stats['malware_captured']}, "
                f"Unique IPs: {stats['unique_attackers']}"
            )
    except RuntimeError as e:
        sys.exit(f"[!] {e}")
    finally:
        print("\n[*] Shutting down...")
        await manager.stop()


if __name__ == "__main__":
    # Run the importable module, not this __main__ copy: the honeypots import
    # core.manager, and there must be only one set of its enums and classes.
    from core.manager import main as run

    asyncio.run(run())
