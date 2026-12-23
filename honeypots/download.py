"""Fetch attacker-supplied URLs for payload capture.

The attacker picks the URL and the honeypot host makes the request, so only
public addresses are allowed: never loopback, the local network or a cloud
metadata service. The check covers every redirect and the address actually
connected to, not just the host name.
"""

import ipaddress
import socket

import aiohttp
from yarl import URL

MAX_REDIRECTS = 5


class Refused(Exception):
    """The URL is not one the honeypot is willing to fetch."""


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return (getattr(ip, "ipv4_mapped", None) or ip).is_global


class _PublicResolver(aiohttp.ThreadedResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        infos = await super().resolve(host, port, family)
        if not all(is_public(info["host"]) for info in infos):
            raise Refused(f"{host} resolves to a non-public address")
        return infos


def _check(url: URL) -> None:
    if url.scheme not in ("http", "https") or not url.host:
        raise Refused(f"not an http(s) URL: {url}")
    try:
        public = is_public(url.host)
    except ValueError:
        # 2130706433 and 127.1 also mean 127.0.0.1, and some aiohttp versions
        # connect to them without asking the resolver.
        if url.host.replace(".", "").isdigit():
            raise Refused(f"non-canonical address: {url.host}") from None
        return  # a host name; _PublicResolver checks what it resolves to
    if not public:
        raise Refused(f"non-public address: {url.host}")


async def fetch_public(url: str, max_bytes: int, timeout: float) -> bytes:
    """Return up to ``max_bytes`` of the body at ``url``, or raise ``Refused``."""
    try:
        target = URL(url)
    except ValueError as e:
        raise Refused(f"malformed URL: {e}") from e
    connector = aiohttp.TCPConnector(resolver=_PublicResolver())
    limit = aiohttp.ClientTimeout(total=timeout)
    async with aiohttp.ClientSession(connector=connector, timeout=limit) as http:
        for _ in range(MAX_REDIRECTS + 1):
            _check(target)
            async with http.get(target, allow_redirects=False) as resp:
                location = resp.headers.get("Location")
                if resp.status in (301, 302, 303, 307, 308) and location:
                    target = target.join(URL(location))
                    continue
                body = bytearray()
                async for chunk in resp.content.iter_chunked(65536):
                    body += chunk
                    if len(body) >= max_bytes:
                        break
                return bytes(body[:max_bytes])
    raise Refused(f"too many redirects: {url}")
