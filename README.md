<p align="center">
  <h1 align="center">PhantomTrap</h1>
  <p align="center">High-interaction honeypot framework with behavioral fingerprinting, campaign detection, and a real-time dashboard.</p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-blue" alt="Python">
  <a href="https://github.com/s-markakis/PhantomTrap/actions/workflows/ci.yml"><img src="https://github.com/s-markakis/PhantomTrap/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License">
  <img src="https://img.shields.io/badge/version-2.0.0-orange" alt="Version">
</p>

---

## Overview

PhantomTrap deploys realistic SSH, HTTP, and MySQL honeypots that are designed to be indistinguishable from real services. It captures attacker sessions, correlates activity across services, identifies known attack tools, and presents everything through a live web dashboard.

**Key capabilities:**

- **Anti-fingerprinting** — Consistent system identity across all services (kernel, hostname, users, /proc). Attackers running `uname -a` over SSH get the same kernel shown in HTTP `phpinfo()` and MySQL `@@version_comment`.
- **Behavioral analysis** — Command timing classification (automated vs. human), n-gram fingerprinting, credential pattern detection (dictionary, spray, targeted).
- **Campaign detection** — Cross-IP correlation via shared credential lists and command sequences. Identifies coordinated attacks from botnets and scan campaigns.
- **C2 identification** — Signature matching for Cobalt Strike, Metasploit, Empire, Mirai, and other frameworks.
- **Real-time dashboard** — WebSocket-powered SPA with live attack feed, session drill-down, attacker profiles, and campaign timelines.

---

## Architecture

```
                        ┌──────────────────────────┐
                        │     HoneypotManager      │
                        │  (core/manager.py)       │
                        │                          │
                        │  SystemProfile           │
                        │  RateLimiter             │
                        │  SessionDatabase         │
                        │  ThreatAnalyzer          │
                        │  SessionCorrelator       │
                        │  BehavioralFingerprinter │
                        └────┬────┬────┬────┬──────┘
                             │    │    │    │
              ┌──────────────┘    │    │    └──────────────┐
              ▼                   ▼    ▼                   ▼
     ┌─────────────┐    ┌────────────┐  ┌─────────────┐  ┌───────────┐
     │  SSH :22    │    │  HTTP :80  │  │ MySQL :3306 │  │ Dashboard │
     │  asyncssh   │    │  aiohttp   │  │ raw TCP     │  │  :8080    │
     └─────────────┘    └────────────┘  └─────────────┘  └───────────┘
```

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/s-markakis/PhantomTrap.git
cd PhantomTrap

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create data directories
mkdir -p data/{malware,signatures,sessions,logs}

# Run
sudo python3 core/manager.py
```

The SSH host key is generated on first run. Stop with Ctrl+C or SIGTERM: sessions still open are scored and saved first.

The dashboard will be available at `http://127.0.0.1:8080` (default credentials: `admin` / `changeme123`). It refuses to start on any non-loopback address until you change the default password.

---

## Configuration

All settings live in `config/honeypot_config.json`. Key sections:

### Services

```json
{
  "honeypots": [
    {"type": "ssh",   "port": 22,   "enabled": true,  "accept_after_failures": 3},
    {"type": "http",  "port": 80,   "enabled": false, "personality": "apache"},
    {"type": "mysql", "port": 3306, "enabled": false}
  ]
}
```

The HTTP honeypot supports `apache`, `nginx`, and `iis` personalities. All headers, error pages, and default pages match the chosen server type.

### Alerting

```json
{
  "alerts": {
    "min_threat_level": 3,
    "channels": {
      "console": {"enabled": true},
      "file":    {"enabled": true, "path": "data/alerts.log"},
      "email":   {"enabled": false, "smtp_server": "smtp.gmail.com", "...": "..."},
      "telegram": {"enabled": false, "bot_token": "...", "chat_id": "..."},
      "webhook":  {"enabled": false, "url": "https://..."}
    }
  }
}
```

### Dashboard

```json
{
  "dashboard": {
    "enabled": true,
    "port": 8080,
    "bind_address": "127.0.0.1",
    "username": "admin",
    "password": "changeme123"
  }
}
```

### Encryption at rest

Optional, off by default. Captured samples, and a copy of the session database made at every clean shutdown, are sealed with [Qsafe](https://github.com/SP1R4/Qsafe) (X25519 + ML-KEM-1024) to a public key. The secret key stays on your workstation, so whoever breaks into the sensor cannot open them.

```bash
# On your workstation. Copy only the .pub file to the sensor's config/keys/.
qsafe keygen --key-file honeypot.sec --pub-file honeypot.pub

# Later, also on your workstation:
qsafe decrypt --key-file honeypot.sec <sha256>.qsafe sample.bin
```

```json
{
  "encryption": {
    "enabled": true,
    "qsafe_bin": "qsafe",
    "recipient_public": "config/keys/honeypot.pub"
  }
}
```

`recipient_public` can also be a list; any one of the matching secret keys opens the file.

- **No plaintext fallback.** If `qsafe` or a key is missing, PhantomTrap refuses to start. If sealing a sample fails later, the sample is dropped and the session keeps its URL, hash and size.
- **What stays readable on the sensor:** the live session database, the logs and the generated YARA rules, which can quote strings from a sample.
- Backups go to `data/backups/`, one per shutdown. Nothing deletes old ones.
- The Docker image does not include `qsafe`. Add it before you enable this there.

Passwords and tokens can also stay out of the config file. Store one with `qsafe secrets set <name>`, write `"qsafe-secret:<name>"` as the value, and set `QSAFE_PASSPHRASE` when you start PhantomTrap (`encryption.secrets_store` picks another store file). A name that cannot be looked up stops the start.

---

## Project Structure

```
.
├── core/
│   ├── manager.py            # Main orchestrator
│   ├── database.py           # SQLite session storage (async)
│   ├── system_profile.py     # Consistent randomized system identity
│   ├── crypto.py             # Optional at-rest encryption (Qsafe)
│   └── rate_limiter.py       # Per-IP sliding window rate limiter
│
├── honeypots/
│   ├── ssh_honeypot.py       # SSH — 30+ commands, pipes, redirects, shell chaining
│   ├── http_honeypot.py      # HTTP — server personalities, session cookies, stateful login
│   ├── mysql_honeypot.py     # MySQL — extended protocol, SHOW responses, error codes
│   └── fake_filesystem.py    # In-memory Ubuntu 22.04 filesystem (~500 files)
│
├── analysis/
│   ├── threat_analyzer.py    # 35+ malicious patterns, C2 detection, advanced scoring
│   ├── correlator.py         # Cross-session IP correlation, campaign clustering
│   ├── behavioral.py         # Timing analysis, n-gram fingerprinting, tool identification
│   ├── c2_patterns.py        # Cobalt Strike, Metasploit, Empire, Mirai signatures
│   ├── signature_gen.py      # YARA rule generation
│   ├── alert_system.py       # Multi-channel alerting
│   └── intelligence.py       # GeoIP, IP reputation
│
├── dashboard/
│   ├── server.py             # REST API + WebSocket server
│   └── static/               # SPA frontend (HTML/CSS/JS, no build step)
│
├── config/
│   └── honeypot_config.json  # Main configuration
│
├── tests/                    # pytest suite
├── requirements.txt          # runtime dependencies
├── requirements-dev.txt      # + test/lint tooling
├── Dockerfile
└── LICENSE
```

---

## Honeypot Details

### SSH Honeypot

- Interactive shell with 30+ commands (`ls`, `cat`, `wget`, `curl`, `ps`, `netstat`, `df`, `free`, `top`, `ifconfig`, `find`, `grep`, etc.)
- Shell features: pipes (`|`), redirects (`>`, `>>`), chaining (`&&`, `||`, `;`), environment variables, command substitution
- Realistic `/proc` filesystem (cpuinfo, meminfo, uptime — all derived from SystemProfile)
- `/etc/passwd` with 21 users, consistent `/etc/hostname`, `/etc/os-release`
- `.bash_history` grows with attacker commands
- Configurable credential acceptance (`credentials` list) with an "accept after N failures" lure (`accept_after_failures`)
- Optional live payload capture: with `fetch_downloads: true`, a `wget`/`curl`
  for a URL makes the honeypot host fetch and store the file (SHA256-named, in
  `data/malware/`), feeding the YARA/alerting pipeline. **Off by default** — it
  makes outbound requests, so only enable it behind strict egress controls.
  Bounded by `max_download_bytes` and `download_timeout`. Loopback, private and
  cloud-metadata addresses are refused, on redirects too.

### HTTP Honeypot

- Server personality system (Apache/nginx/IIS) — headers, error pages, and default pages all match
- Attack-path responses: `/wp-admin`, `/.env`, `/.git/HEAD`, `/phpinfo.php`, `/phpmyadmin`, `/actuator`, `/api/`
- Session cookies (`PHPSESSID`) with stateful login flow
- Dynamic headers: `ETag`, `Last-Modified`, `X-Request-ID`, `Cache-Control`
- Timing variance to mimic real server response times
- One session per client IP, closed and saved after `session_idle_seconds` (default 300) without a request
- Uploaded files are captured up to `max_upload_bytes` (default 10 MB)

### MySQL Honeypot

- MySQL wire protocol implementation with 8 COM_* commands
- `SHOW DATABASES`, `SHOW TABLES`, `SHOW ENGINES`, `SHOW VARIABLES`, `SHOW STATUS`, `SHOW PROCESSLIST`
- Per-database table schemas (webapp, customers, mysql, information_schema, performance_schema)
- `SELECT` queries against fake data, `information_schema` queries
- Proper MySQL error codes (1064, 1146, 1049) with SQL states
- Incrementing connection IDs

---

## Analysis Pipeline

Every session flows through:

1. **Threat Analyzer** — Pattern matching against 35+ indicators (reverse shells, download cradles, privilege escalation, lateral movement, container escape, encoded payloads)
2. **Session Correlator** — Links sessions from the same IP, detects campaigns via shared credentials and command fingerprints
3. **Behavioral Fingerprinter** — Classifies timing (automated/human), credential strategy (dictionary/spray/targeted), and identifies tools (Mirai, cryptominers, manual operators)
4. **C2 Detector** — Matches against known C2 framework signatures
5. **Database** — All data persisted to SQLite for dashboard queries and historical analysis

---

## Testing

```bash
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

CI runs the suite on Python 3.10–3.13 and checks formatting with `black` on every
push and pull request (`.github/workflows/ci.yml`).

| Test Suite                | Coverage Area                                                |
|---------------------------|--------------------------------------------------------------|
| test_behavioral.py        | Timing, n-grams, credential patterns, tool ID                |
| test_correlator.py        | IP linking, campaign detection                               |
| test_dashboard.py         | API endpoints, auth, WebSocket, pagination                   |
| test_database.py          | Session CRUD, profiles, campaigns, stats, alerts             |
| test_fake_filesystem.py   | /proc, ls, globs, paths, file ops, content                   |
| test_http_honeypot.py     | Routes, cookies, headers, personalities                      |
| test_mysql_honeypot.py    | Protocol, COM_PING, SHOW, errors, connection IDs             |
| test_rate_limiter.py      | Per-IP limits, global flood cap, reset                       |
| test_ssh_auth.py          | Credential acceptance, accept-after-failures                 |
| test_threat_analyzer.py   | Pattern matching, classification, scoring                    |
| test_alert_system.py      | Webhook/Telegram payloads, no secrets in logs                |
| test_capture_integrity.py | Real clients: startup, attribution, session lifecycle        |
| test_crypto.py            | Sealing, no plaintext on failure, config secrets             |
| test_download.py          | SSRF guard, redirects, size limit                            |
| test_ssh_integration.py   | Interactive login with a real SSH client                     |

---

## Deployment

### Docker

```bash
# Build
docker build -t phantomtrap .

# Run — map honeypot ports and keep the dashboard local.
# The container runs as a non-root user; -p maps host ports without host root.
docker run -d --name phantomtrap \
  -p 22:22 \
  -p 127.0.0.1:8080:8080 \
  -v phantomtrap-data:/opt/phantomtrap/data \
  phantomtrap
```

To reach the dashboard through the published port, mount your own
`config/honeypot_config.json` with `dashboard.bind_address` set to `0.0.0.0` and
a new `dashboard.password`.

Captured sessions, malware, and signatures persist in the `phantomtrap-data`
volume. For containment, run it on an isolated network and restrict egress (see
Network Recommendations below) — this matters especially if you enable SSH
download capture.

### Systemd (Production)

```ini
# /etc/systemd/system/phantomtrap.service
[Unit]
Description=PhantomTrap Honeypot
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/phantomtrap
ExecStart=/opt/phantomtrap/.venv/bin/python3 core/manager.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable phantomtrap
sudo systemctl start phantomtrap
```

### Network Recommendations

- Deploy on a dedicated VM or isolated VLAN
- Allow inbound on honeypot ports only
- Block or restrict outbound traffic (except DNS, NTP, alerting)
- Bind the dashboard to `127.0.0.1` and access via SSH tunnel

---

## Legal

**For authorized security research and network defense only.** Deploy only on infrastructure you own or have explicit written permission to monitor. Ensure proper containment to prevent the honeypot from being used as a pivot point. Comply with all applicable laws and regulations.

---

## License

MIT License. See [LICENSE](LICENSE) for details.
