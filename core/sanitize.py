"""Make attacker-controlled text safe to print and log."""

import re

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def escape_control(text: str) -> str:
    """Escape control characters, so input cannot forge log lines or drive the
    terminal of whoever reads them."""
    return _CONTROL.sub(lambda m: m[0].encode("unicode_escape").decode(), text)
