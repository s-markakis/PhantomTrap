"""At-rest encryption: with it switched on, nothing it covers may reach the disk
in the clear, and a sensor that cannot encrypt must refuse to start.

A fake ``qsafe`` stands in for the real one, so CI needs no native library. The
last test runs the real binary where there is one.
"""

import asyncio
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time

import pytest

from core.crypto import EncryptionError, QsafeEncryptor, resolve_config_secrets
from core.manager import HoneypotManager, HoneypotSession, HoneypotType

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = b"#!/bin/sh\necho dropper\n"

# Reverses its input, so a test can tell sealed from plain and undo it.
FAKE = """#!{python}
import os, sys, time
args = sys.argv[1:]
if args[0] == "encrypt":
    keys = [args[i + 1] for i, a in enumerate(args) if a == "-r"]
    if not keys or not all(os.path.isfile(k) for k in keys):
        sys.exit("cannot read public key")
    data = sys.stdin.buffer.read()
    if data and os.path.exists(__file__ + ".empty"):
        sys.exit(0)
    if data and os.path.exists(__file__ + ".broken"):
        sys.stdout.write("half a file")
        sys.exit("boom")
    if data and os.path.exists(__file__ + ".slow"):
        time.sleep(1)
    sys.stdout.buffer.write(b"SEALED:%d:" % len(keys) + data[::-1])
elif args[:2] == ["secrets", "get"]:
    if os.environ.get("QSAFE_PASSPHRASE") != "generated-pass" or args[2] == "missing":
        sys.exit("no such secret")
    print("" if args[2] == "blank" else "value-of-" + args[2])
else:
    sys.exit("unknown command")
"""


def _unseal(path):
    with open(path, "rb") as f:
        return f.read().split(b":", 2)[2][::-1]


@pytest.fixture
def qsafe(tmp_path):
    path = tmp_path / "bin" / "qsafe"
    path.parent.mkdir()
    path.write_text(FAKE.replace("{python}", sys.executable))
    path.chmod(0o755)
    return path


@pytest.fixture
def config(tmp_path, qsafe):
    pub = tmp_path / "honeypot.pub"
    pub.write_text("public")
    return {"enabled": True, "qsafe_bin": str(qsafe), "recipient_public": str(pub)}


@pytest.fixture
def make_manager(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    made = []

    def make(encryption, **extra):
        m = HoneypotManager(
            {
                "logging": {"log_file": str(tmp_path / "hp.log")},
                "encryption": encryption,
                **extra,
            }
        )
        made.append(m)
        return m

    yield make
    for m in made:
        for handler in list(m.logger.handlers):
            handler.close()
            m.logger.removeHandler(handler)


async def _capture(manager, data=SAMPLE):
    session = HoneypotSession("s1", "203.0.113.9", 4444, HoneypotType.SSH)
    manager.active_sessions["s1"] = session
    await manager._on_file_download("s1", "http://203.0.113.9/x", data)
    return session


def _files_containing(root, needle):
    return [
        os.path.join(d, name)
        for d, _, names in os.walk(root)
        for name in names
        if needle in open(os.path.join(d, name), "rb").read()
    ]


# -- refusing to start ----------------------------------------------------


@pytest.mark.parametrize(
    "broken",
    [
        {"qsafe_bin": "/nonexistent/qsafe"},
        {"recipient_public": None},
        {"recipient_public": []},
        {"recipient_public": "/nonexistent/key.pub"},
    ],
)
@pytest.mark.asyncio
async def test_enabled_but_unusable_refuses_to_start(config, make_manager, broken):
    manager = make_manager({**config, **broken})
    with pytest.raises(EncryptionError):
        await manager.initialize()
    assert not manager.honeypots


def test_no_key_is_caught_before_qsafe_picks_its_own(config):
    # Without -r, qsafe falls back to a key pair in the working directory.
    with pytest.raises(EncryptionError, match="recipient_public"):
        QsafeEncryptor({**config, "recipient_public": []}).check()


def test_encryption_is_off_unless_asked_for():
    assert not QsafeEncryptor(None).enabled
    assert not QsafeEncryptor({"recipient_public": "a.pub"}).enabled


def test_startup_failure_exits_with_a_message(config, tmp_path):
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps({"encryption": {**config, "qsafe_bin": "/nonexistent/qsafe"}})
    )
    done = subprocess.run(
        [sys.executable, "-m", "core.manager", str(path)],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": ROOT},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 1
    assert "encryption" in done.stderr
    assert "Traceback" not in done.stderr


# -- captured malware -----------------------------------------------------


@pytest.mark.asyncio
async def test_sample_is_plain_when_encryption_is_off(make_manager, tmp_path):
    session = await _capture(make_manager({"enabled": False}))
    path = session.files_downloaded[0]["path"]
    assert (tmp_path / path).read_bytes() == SAMPLE


@pytest.mark.asyncio
async def test_sample_is_sealed_and_never_plain(config, make_manager, tmp_path):
    session = await _capture(make_manager(config))
    path = session.files_downloaded[0]["path"]
    assert path == f"data/malware/{hashlib.sha256(SAMPLE).hexdigest()}.qsafe"
    assert _unseal(tmp_path / path) == SAMPLE
    assert _files_containing(tmp_path / "data", SAMPLE) == []


@pytest.mark.parametrize("fault", ["broken", "empty"])
@pytest.mark.asyncio
async def test_failed_sealing_drops_the_sample_but_keeps_the_record(
    config, make_manager, qsafe, tmp_path, fault
):
    manager = make_manager(config)
    open(f"{qsafe}.{fault}", "w").close()
    session = await _capture(manager)
    assert os.listdir(tmp_path / "data" / "malware") == []
    assert "path" not in session.files_downloaded[0]
    assert session.malware_samples == [hashlib.sha256(SAMPLE).hexdigest()]
    assert manager.stats["malware_captured"] == 1


@pytest.mark.asyncio
async def test_sealing_does_not_freeze_the_honeypot(config, make_manager, qsafe):
    manager = make_manager(config)
    open(f"{qsafe}.slow", "w").close()
    worst, last = 0.0, time.monotonic()
    task = asyncio.create_task(_capture(manager))
    while not task.done():
        await asyncio.sleep(0.01)
        now = time.monotonic()
        worst, last = max(worst, now - last), now
    await task
    assert worst < 0.7


@pytest.mark.asyncio
async def test_hanging_up_during_sealing_does_not_hide_the_capture(
    config, make_manager, qsafe
):
    manager = make_manager(config)
    open(f"{qsafe}.slow", "w").close()
    task = asyncio.create_task(_capture(manager))
    await asyncio.sleep(0.3)
    session = manager.active_sessions["s1"]
    assert not task.done()
    assert session.malware_samples == [hashlib.sha256(SAMPLE).hexdigest()]
    assert len(session.files_downloaded) == 1
    await task


@pytest.mark.asyncio
async def test_every_recipient_gets_a_key(config, tmp_path):
    second = tmp_path / "second.pub"
    second.write_text("public")
    both = [config["recipient_public"], str(second)]
    out = await QsafeEncryptor({**config, "recipient_public": both}).seal_to_file(
        b"x", str(tmp_path / "a")
    )
    with open(out, "rb") as f:
        assert f.read().startswith(b"SEALED:2:")


# -- database backup ------------------------------------------------------


@pytest.mark.asyncio
async def test_shutdown_leaves_a_sealed_database_backup(config, make_manager, tmp_path):
    manager = make_manager(config, honeypots=[], dashboard={"enabled": False})
    await manager.initialize()
    await manager.stop()
    (name,) = os.listdir(tmp_path / "data" / "backups")
    assert name.endswith(".db.qsafe")
    restored = tmp_path / "restored.db"
    restored.write_bytes(_unseal(tmp_path / "data" / "backups" / name))
    with sqlite3.connect(restored) as db:
        assert db.execute("pragma integrity_check").fetchone() == ("ok",)
        assert db.execute("select count(*) from sqlite_master").fetchone()[0] > 0


@pytest.mark.asyncio
async def test_no_backup_when_encryption_is_off(make_manager, tmp_path):
    manager = make_manager(
        {"enabled": False}, honeypots=[], dashboard={"enabled": False}
    )
    await manager.initialize()
    await manager.stop()
    assert not (tmp_path / "data" / "backups").exists()


# -- secrets in the config ------------------------------------------------


def test_secrets_are_filled_in(config, monkeypatch):
    monkeypatch.setenv("QSAFE_PASSPHRASE", "generated-pass")
    resolved = resolve_config_secrets(
        {
            "encryption": config,
            "dashboard": {"password": "qsafe-secret:dash", "port": 8080},
            "list": ["qsafe-secret:one", "plain"],
        }
    )
    assert resolved["dashboard"] == {"password": "value-of-dash", "port": 8080}
    assert resolved["list"] == ["value-of-one", "plain"]


@pytest.mark.parametrize(
    "name,passphrase",
    [("missing", "generated-pass"), ("blank", "generated-pass"), ("x", "")],
)
def test_unresolved_secret_is_an_error(config, monkeypatch, name, passphrase):
    # Left in place, the placeholder itself would become the dashboard password.
    monkeypatch.setenv("QSAFE_PASSPHRASE", passphrase)
    with pytest.raises(EncryptionError, match=name):
        resolve_config_secrets(
            {
                "encryption": config,
                "dashboard": {"password": f"qsafe-secret:{name}"},
            }
        )


def test_config_without_secrets_never_runs_qsafe():
    config = {"encryption": {"qsafe_bin": "/nonexistent"}, "a": ["b", 1, None, True]}
    assert resolve_config_secrets(config) == config


# -- the real thing -------------------------------------------------------


@pytest.mark.skipif(not shutil.which("qsafe"), reason="qsafe is not installed")
@pytest.mark.asyncio
async def test_real_qsafe_opens_what_we_seal(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("QSAFE_PASSPHRASE", os.urandom(16).hex())
    sec, pub = str(tmp_path / "k.sec"), str(tmp_path / "k.pub")
    subprocess.run(
        ["qsafe", "keygen", "--key-file", sec, "--pub-file", pub],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    encryptor = QsafeEncryptor({"enabled": True, "recipient_public": pub})
    encryptor.check()
    data = os.urandom(3_000_000)
    out = await encryptor.seal_to_file(data, str(tmp_path / "sample"))
    opened = subprocess.run(
        ["qsafe", "decrypt", "--key-file", sec, out, "-"],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    assert opened.stdout == data
