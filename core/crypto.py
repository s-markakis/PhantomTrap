"""Optional at-rest encryption with Qsafe (https://github.com/SP1R4/Qsafe).

A honeypot is the machine most likely to be broken into. With ``encryption``
enabled, captured malware and database backups are sealed to a public key whose
secret half never touches the sensor, so whoever roots it cannot read them.

There is no plaintext fallback: a sensor that is told to encrypt and cannot
refuses to start, and an artifact that fails to seal is dropped.
"""

import asyncio
import os
import subprocess
from typing import Any, Dict, List, Optional

SUFFIX = ".qsafe"
SECRET_PREFIX = "qsafe-secret:"
TIMEOUT = 30


class EncryptionError(RuntimeError):
    """Qsafe could not do what the configuration asks for."""


def _run(qsafe_bin: str, args: List[str], data: bytes = b"") -> bytes:
    # Qsafe reads the passphrase from $QSAFE_PASSPHRASE. stdin is always a pipe,
    # so it can never stop to ask for one.
    try:
        done = subprocess.run(
            [qsafe_bin, *args], input=data, capture_output=True, timeout=TIMEOUT
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise EncryptionError(f"could not run qsafe: {e}") from e
    if done.returncode != 0:
        reason = done.stderr.decode("utf-8", "replace").strip()
        raise EncryptionError(f"qsafe {args[0]} failed: {reason}")
    return done.stdout


class QsafeEncryptor:
    """Seals artifacts to one or more public keys. It cannot open them."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        config = config or {}
        self.enabled = bool(config.get("enabled", False))
        self.qsafe_bin = config.get("qsafe_bin", "qsafe")
        recipients = config.get("recipient_public") or []
        self.recipients = [recipients] if isinstance(recipients, str) else recipients

    def _seal(self, data: bytes) -> bytes:
        if not self.recipients:
            raise EncryptionError("encryption.recipient_public is not set")
        keys = [arg for key in self.recipients for arg in ("-r", key)]
        sealed = _run(self.qsafe_bin, ["encrypt", *keys, "-", "-"], data)
        if not sealed:
            raise EncryptionError("qsafe encrypt returned nothing")
        return sealed

    def check(self) -> None:
        """Prove that the binary and every key work, by sealing nothing much."""
        self._seal(b"")

    async def seal_to_file(self, data: bytes, base_path: str) -> str:
        """Write ``data``, sealed, to ``base_path + SUFFIX`` and return that path."""
        path = base_path + SUFFIX
        # In a thread: an attacker chooses when this runs and how big it is.
        sealed = await asyncio.to_thread(self._seal, data)
        with open(path, "wb") as f:
            f.write(sealed)
        return path


def resolve_config_secrets(config: Dict[str, Any]) -> Dict[str, Any]:
    """Return ``config`` with each ``"qsafe-secret:<name>"`` value looked up.

    An unknown name is an error. Left in place, the placeholder would become the
    password it stands for, and anyone who has read the docs could guess it.
    """
    options = config.get("encryption", {})
    store = (
        ["--store", options["secrets_store"]] if options.get("secrets_store") else []
    )

    def resolve(node: Any) -> Any:
        if isinstance(node, dict):
            return {key: resolve(value) for key, value in node.items()}
        if isinstance(node, list):
            return [resolve(value) for value in node]
        if not (isinstance(node, str) and node.startswith(SECRET_PREFIX)):
            return node
        name = node[len(SECRET_PREFIX) :]
        try:
            out = _run(
                options.get("qsafe_bin", "qsafe"), ["secrets", "get", name, *store]
            )
        except EncryptionError as e:
            raise EncryptionError(f"secret {name!r}: {e}") from e
        value = out.decode("utf-8").rstrip("\r\n")
        if not value:
            raise EncryptionError(f"secret {name!r} is empty")
        return value

    return resolve(config)
