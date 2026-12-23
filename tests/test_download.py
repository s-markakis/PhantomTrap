"""Payload capture fetches attacker-chosen URLs, so it must not reach inside."""

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from honeypots import download


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://2130706433/",
        "http://127.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "http:///nohost",
    ],
)
async def test_refuses_internal_and_non_http_targets(url):
    with pytest.raises(download.Refused):
        await download.fetch_public(url, max_bytes=10, timeout=2)


async def _server(handler):
    app = web.Application()
    app.router.add_get("/{p:.*}", handler)
    server = TestServer(app)
    await server.start_server()
    return server


@pytest.mark.asyncio
async def test_fetches_and_truncates(monkeypatch):
    monkeypatch.setattr(download, "is_public", lambda address: True)

    async def handler(request):
        return web.Response(body=b"A" * 100)

    server = await _server(handler)
    try:
        url = str(server.make_url("/x"))
        assert await download.fetch_public(url, 1000, 5) == b"A" * 100
        assert await download.fetch_public(url, 10, 5) == b"A" * 10
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_redirect_to_internal_address_is_refused(monkeypatch):
    monkeypatch.setattr(download, "is_public", lambda a: a != "169.254.169.254")

    async def handler(request):
        raise web.HTTPFound("http://169.254.169.254/latest/meta-data/")

    server = await _server(handler)
    try:
        with pytest.raises(download.Refused):
            await download.fetch_public(str(server.make_url("/x")), 1000, 5)
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_redirect_loop_stops(monkeypatch):
    monkeypatch.setattr(download, "is_public", lambda address: True)
    hits = []

    async def handler(request):
        hits.append(1)
        raise web.HTTPFound("/again")

    server = await _server(handler)
    try:
        with pytest.raises(download.Refused):
            await download.fetch_public(str(server.make_url("/x")), 1000, 5)
    finally:
        await server.close()
    assert len(hits) == download.MAX_REDIRECTS + 1


@pytest.mark.asyncio
async def test_endless_body_stops_at_the_limit(monkeypatch):
    monkeypatch.setattr(download, "is_public", lambda address: True)

    async def handler(request):
        resp = web.StreamResponse()
        await resp.prepare(request)
        while True:
            await resp.write(b"A" * 65536)

    server = await _server(handler)
    try:
        url = str(server.make_url("/x"))
        assert len(await download.fetch_public(url, 100_000, 5)) == 100_000
    finally:
        await server.close()
