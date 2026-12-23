"""End-to-end SSH honeypot test: a real asyncssh client logs in and runs a
command through the interactive shell.

This guards the session wiring (SSHServer.session_requested) — the honeypot
previously passed its session factory as process_factory to create_server,
which made asyncssh drop every connection right after auth. A unit test on the
auth logic cannot catch that; only a live session can.
"""

import asyncio
import logging

import asyncssh
import pytest

from honeypots.ssh_honeypot import SSHHoneypot


async def _read_until(stream, marker, timeout=3.0):
    buf = ""
    try:
        while marker not in buf:
            buf += await asyncio.wait_for(stream.read(1024), timeout=timeout)
    except asyncio.TimeoutError:
        pass
    return buf


@pytest.mark.asyncio
async def test_interactive_shell_login_and_command(tmp_path):
    hp = SSHHoneypot(
        {
            "port": 0,  # ephemeral
            "bind_address": "127.0.0.1",
            "host_key_path": str(tmp_path / "ssh_host_key"),
            "credentials": [["root", "root"]],
        },
        logging.getLogger("test-ssh-int"),
    )
    await hp.start()
    port = hp.server.get_port()
    try:
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="root",
            password="root",
            known_hosts=None,
        ) as conn:
            proc = await conn.create_process(term_type="xterm")

            # Prompt should arrive once the shell session starts.
            prompt = await _read_until(proc.stdout, "#")
            assert "@" in prompt and "#" in prompt  # e.g. root@host:~#

            proc.stdin.write("whoami\n")
            out = await _read_until(proc.stdout, "root")
            assert "root" in out

            proc.stdin.write("exit\n")
            await asyncio.wait_for(proc.wait_closed(), timeout=3.0)
    finally:
        await hp.stop()


@pytest.mark.asyncio
async def test_wrong_password_is_rejected(tmp_path):
    hp = SSHHoneypot(
        {
            "port": 0,
            "bind_address": "127.0.0.1",
            "host_key_path": str(tmp_path / "ssh_host_key"),
            "credentials": [["root", "root"]],
            "accept_after_failures": 0,
        },
        logging.getLogger("test-ssh-int"),
    )
    await hp.start()
    port = hp.server.get_port()
    try:
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="root",
                password="definitely-wrong",
                known_hosts=None,
                preferred_auth=["password"],
            )
    finally:
        await hp.stop()
