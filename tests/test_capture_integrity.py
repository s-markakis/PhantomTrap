"""What a honeypot must never get wrong: it starts, it records every attacker,
and it files each action under the attacker who did it.

These run the real manager with real clients on ephemeral loopback ports.
"""

import asyncio
import json
import logging
import os
import signal
import socket
import subprocess
import sys

import aiohttp
import asyncssh
import pytest

from core.manager import HoneypotManager, HoneypotSession
from honeypots.http_honeypot import HTTPHoneypot
from honeypots.mysql_honeypot import MySQLHoneypot
from honeypots.ssh_honeypot import SSHHoneypot

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = logging.getLogger("test-capture")


def _ssh(tmp_path, **extra):
    config = {
        "port": 0,
        "bind_address": "127.0.0.1",
        "host_key_path": str(tmp_path / "ssh_host_key"),
        "credentials": [["root", "root"]],
        **extra,
    }
    return SSHHoneypot(config, LOG)


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    m = HoneypotManager({"logging": {"log_file": str(tmp_path / "hp.log")}})
    yield m
    for handler in list(m.logger.handlers):
        handler.close()
        m.logger.removeHandler(handler)


def _attach(manager, honeypot):
    honeypot.on_connection = manager._on_connection
    honeypot.on_authentication = manager._on_authentication
    honeypot.on_command = manager._on_command
    honeypot.on_file_download = manager._on_file_download
    honeypot.on_session_end = manager.end_session
    manager.honeypots[id(honeypot)] = honeypot
    return honeypot


def _connect(port, **kw):
    return asyncssh.connect(
        "127.0.0.1",
        port=port,
        username="root",
        password="root",
        known_hosts=None,
        **kw,
    )


async def _until(condition, timeout=3.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        assert asyncio.get_running_loop().time() < deadline, "condition never met"
        await asyncio.sleep(0.01)


# --- startup -----------------------------------------------------------------


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_documented_command_starts_and_sigterm_saves_open_sessions(tmp_path):
    """`python3 core/manager.py` is the README and Dockerfile entry point."""
    port = _free_port()
    config = {
        "logging": {"log_file": str(tmp_path / "logs" / "hp.log")},
        "honeypots": [
            {
                "type": "ssh",
                "port": port,
                "bind_address": "127.0.0.1",
                "host_key_path": str(tmp_path / "ssh_host_key"),
            }
        ],
        "storage": {"json_session_backup": True},
        "threat_intel": {"enable_geolocation": False, "check_reputation": False},
    }
    (tmp_path / "config.json").write_text(json.dumps(config))
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "core", "manager.py"), "config.json"],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        banner = b""
        for _ in range(200):
            if proc.poll() is not None:
                break
            try:
                conn = socket.create_connection(("127.0.0.1", port), timeout=1)
            except OSError:
                import time

                time.sleep(0.05)
                continue
            banner = conn.recv(64)
            break
        assert banner.startswith(b"SSH-2.0-"), proc.communicate(timeout=5)[0]
        proc.send_signal(signal.SIGTERM)
        output, _ = proc.communicate(timeout=15)
    finally:
        proc.kill()
    assert proc.returncode == 0, output
    assert len(list((tmp_path / "data" / "sessions").glob("*.json"))) == 1
    assert (tmp_path / "logs" / "hp.log").exists()


@pytest.mark.asyncio
async def test_start_fails_when_no_honeypot_can_listen(manager, tmp_path):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        hp = _attach(manager, _ssh(tmp_path, port=taken.getsockname()[1]))
        with pytest.raises(RuntimeError, match="No honeypot"):
            await manager.start()
        await hp.stop()


# --- SSH -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_commands_are_filed_under_the_connection_that_ran_them(manager, tmp_path):
    hp = _attach(manager, _ssh(tmp_path))
    await hp.start()
    port = hp.server.get_port()
    try:
        async with _connect(port) as first, _connect(port) as second:
            first_port = first.get_extra_info("sockname")[1]
            await first.run("echo from-first")
            await second.run("echo from-second")
            await _until(
                lambda: sum(
                    len(s.commands_executed) for s in manager.active_sessions.values()
                )
                == 2
            )
            commands = {
                s.source_port: [c["command"] for c in s.commands_executed]
                for s in manager.active_sessions.values()
            }
            assert commands.pop(first_port) == ["echo from-first"]
            assert list(commands.values()) == [["echo from-second"]]
        await _until(lambda: not manager.active_sessions)
        assert not hp.sessions  # nothing left behind per connection
    finally:
        await hp.stop()


@pytest.mark.asyncio
async def test_exec_request_returns_output_and_exits(tmp_path):
    """`ssh host cmd` is what bots use; a prompt or a hang gives us away."""
    hp = _ssh(tmp_path)
    await hp.start()
    try:
        async with _connect(hp.server.get_port()) as conn:
            result = await asyncio.wait_for(conn.run("echo hi"), timeout=3)
            assert (result.stdout, result.exit_status) == ("hi\n", 0)
            result = await asyncio.wait_for(conn.run("exit"), timeout=3)
            assert "@" not in result.stdout
    finally:
        await hp.stop()


@pytest.mark.asyncio
async def test_banner_does_not_reveal_the_library(tmp_path):
    hp = _ssh(tmp_path)
    await hp.start()
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", hp.server.get_port()
        )
        banner = await asyncio.wait_for(reader.readline(), timeout=3)
        writer.close()
    finally:
        await hp.stop()
    assert banner.startswith(b"SSH-2.0-OpenSSH_")


@pytest.mark.asyncio
async def test_first_login_is_recorded_while_lookups_are_slow(manager, tmp_path):
    class SlowIntel:
        async def get_geolocation(self, ip):
            await asyncio.sleep(1)
            return {}

        async def check_ip(self, ip):
            return {}

    manager.intelligence_feed = SlowIntel()
    hp = _attach(manager, _ssh(tmp_path))
    await hp.start()
    try:
        async with _connect(hp.server.get_port()):
            (session,) = manager.active_sessions.values()
            await _until(lambda: session.credentials_attempted, timeout=0.5)
    finally:
        await hp.stop()


@pytest.mark.asyncio
async def test_rate_limited_connection_is_dropped_not_served_unrecorded(
    manager, tmp_path
):
    class DenyAll:
        def is_allowed(self, ip):
            return False

    manager.rate_limiter = DenyAll()
    hp = _attach(manager, _ssh(tmp_path))
    await hp.start()
    try:
        with pytest.raises((asyncssh.Error, OSError)):
            async with _connect(hp.server.get_port()) as conn:
                await conn.run("id")
    finally:
        await hp.stop()


def test_host_key_is_private(tmp_path):
    _ssh(tmp_path)
    assert (tmp_path / "ssh_host_key").stat().st_mode & 0o077 == 0


def test_failed_username_table_is_bounded(tmp_path):
    hp = _ssh(tmp_path, accept_after_failures=2)
    for i in range(hp.MAX_TRACKED_USERS * 2):
        hp._evaluate_auth(f"user{i}", "x")
    assert len(hp._auth_failures) <= hp.MAX_TRACKED_USERS


# --- HTTP ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_http_session_is_one_per_client_and_gets_closed(manager):
    hp = _attach(manager, HTTPHoneypot({"port": 0, "bind_address": "127.0.0.1"}, LOG))
    await hp.start()
    port = hp.runner.addresses[0][1]
    ended = []

    async def end(session_id):
        ended.append(manager.active_sessions[session_id])
        await manager.end_session(session_id)

    hp.on_session_end = end
    # Scanners do not keep cookies: a client per request, none shared.
    for path in ("/", "/.env"):
        async with aiohttp.ClientSession() as http:
            async with http.get(f"http://127.0.0.1:{port}{path}") as resp:
                await resp.read()
    assert len(manager.active_sessions) == 1

    await hp.expire_sessions(idle_seconds=60)
    assert not ended  # still fresh
    await hp.stop()
    assert [c["command"] for c in ended[0].commands_executed] == ["GET /", "GET /.env"]
    assert not manager.active_sessions


@pytest.mark.asyncio
async def test_http_idle_session_expires(manager):
    hp = _attach(manager, HTTPHoneypot({"port": 0, "bind_address": "127.0.0.1"}, LOG))
    await hp.start()
    try:
        async with aiohttp.ClientSession() as http:
            await http.get(f"http://127.0.0.1:{hp.runner.addresses[0][1]}/")
        await asyncio.sleep(0.02)
        await hp.expire_sessions(idle_seconds=0.01)
        assert not manager.active_sessions
    finally:
        await hp.stop()


# --- MySQL ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mysql_login_is_recorded(manager):
    hp = _attach(manager, MySQLHoneypot({"port": 0, "bind_address": "127.0.0.1"}, LOG))
    await hp.start()
    try:
        reader, writer = await asyncio.open_connection(
            *hp.server.sockets[0].getsockname()
        )
        header = await reader.readexactly(4)
        await reader.readexactly(int.from_bytes(header[:3], "little"))
        login = bytes(32) + b"dbadmin\x00\x00"
        writer.write(len(login).to_bytes(3, "little") + b"\x01" + login)
        await _until(
            lambda: any(
                s.credentials_attempted for s in manager.active_sessions.values()
            )
        )
        (session,) = manager.active_sessions.values()
        assert session.credentials_attempted[0]["username"] == "dbadmin"
        writer.close()
        await _until(lambda: not manager.active_sessions)
        assert not hp.sessions
    finally:
        await hp.stop()


# --- logs ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_attacker_cannot_forge_log_lines(manager, tmp_path):
    session = HoneypotSession("203.0.113.9", 1, "ssh", 22)
    await manager._on_connection(session)
    await manager._on_authentication(
        session.session_id, "x\n[2026-01-01] FORGED\x1b[2J", "p", False
    )
    log = (tmp_path / "hp.log").read_text()
    assert "\x1b" not in log
    assert not any(line.startswith("[2026-01-01] FORGED") for line in log.splitlines())
    assert "FORGED" in log
