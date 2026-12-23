"""Tests for the Dashboard server."""

import sys
import os
import pytest
import pytest_asyncio
import base64
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aiohttp.test_utils import TestClient, TestServer
from dashboard.server import DashboardServer
from core.database import SessionDatabase


def _auth_header(user="admin", password="changeme123"):
    """Build Basic Auth header value."""
    creds = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {creds}"}


@pytest_asyncio.fixture
async def db(tmp_path):
    database = SessionDatabase(str(tmp_path / "test.db"))
    await database.initialize()
    yield database
    await database.close()


@pytest_asyncio.fixture
async def dashboard(db):
    config = {
        "port": 0,
        "bind_address": "127.0.0.1",
        "username": "admin",
        "password": "changeme123",
    }
    server = DashboardServer(config, database=db)
    return server


@pytest_asyncio.fixture
async def client(dashboard):
    from aiohttp import web

    dashboard.app = web.Application(middlewares=[dashboard._auth_middleware])
    dashboard._setup_routes()
    async with TestClient(TestServer(dashboard.app)) as tc:
        yield tc


# --- Auth middleware ---


@pytest.mark.asyncio
async def test_no_auth_returns_401(client):
    resp = await client.get("/api/stats")
    assert resp.status == 401
    assert "WWW-Authenticate" in resp.headers


@pytest.mark.asyncio
async def test_wrong_auth_returns_401(client):
    resp = await client.get("/api/stats", headers=_auth_header("admin", "wrong"))
    assert resp.status == 401


@pytest.mark.asyncio
async def test_valid_auth_returns_200(client):
    resp = await client.get("/api/stats", headers=_auth_header())
    assert resp.status == 200


# --- Stats endpoint ---


@pytest.mark.asyncio
async def test_api_stats_empty(client):
    resp = await client.get("/api/stats", headers=_auth_header())
    data = await resp.json()
    assert data["total_sessions"] == 0


@pytest.mark.asyncio
async def test_api_stats_with_data(client, db):
    await db.save_session(
        {
            "session_id": "s1",
            "timestamp": "2024-01-01T00:00:00",
            "source_ip": "10.0.0.1",
            "source_port": 1234,
            "target_service": "ssh",
            "target_port": 22,
            "duration": 10,
            "successful_auth": False,
            "auth_details": {},
            "threat_level": "LOW",
            "threat_score": 3,
            "attacker_type": "script_kiddie",
            "geolocation": {},
            "tags": [],
            "commands_executed": [
                {"command": "whoami", "timestamp": "2024-01-01T00:00:01"}
            ],
            "credentials_attempted": [],
            "files_downloaded": [],
        }
    )

    resp = await client.get("/api/stats", headers=_auth_header())
    data = await resp.json()
    assert data["total_sessions"] == 1


# --- Sessions endpoints ---


@pytest.mark.asyncio
async def test_api_sessions_empty(client):
    resp = await client.get("/api/sessions", headers=_auth_header())
    data = await resp.json()
    assert data == []


@pytest.mark.asyncio
async def test_api_sessions_with_filter(client, db):
    for i in range(3):
        await db.save_session(
            {
                "session_id": f"s{i}",
                "timestamp": "2024-01-01T00:00:00",
                "source_ip": f"10.0.0.{i}",
                "source_port": 1234,
                "target_service": "ssh" if i < 2 else "http",
                "target_port": 22,
                "duration": 10,
                "successful_auth": False,
                "auth_details": {},
                "threat_level": "LOW",
                "threat_score": 3,
                "attacker_type": "unknown",
                "geolocation": {},
                "tags": [],
                "commands_executed": [],
                "credentials_attempted": [],
                "files_downloaded": [],
            }
        )

    resp = await client.get("/api/sessions?service=ssh", headers=_auth_header())
    data = await resp.json()
    assert len(data) == 2


@pytest.mark.asyncio
async def test_api_session_detail_not_found(client):
    resp = await client.get("/api/sessions/nonexistent", headers=_auth_header())
    assert resp.status == 404


@pytest.mark.asyncio
async def test_api_session_detail_found(client, db):
    await db.save_session(
        {
            "session_id": "detail-1",
            "timestamp": "2024-01-01T00:00:00",
            "source_ip": "10.0.0.1",
            "source_port": 1234,
            "target_service": "ssh",
            "target_port": 22,
            "duration": 10,
            "successful_auth": False,
            "auth_details": {},
            "threat_level": "LOW",
            "threat_score": 3,
            "attacker_type": "unknown",
            "geolocation": {},
            "tags": [],
            "commands_executed": [
                {"command": "ls", "timestamp": "2024-01-01T00:00:01"}
            ],
            "credentials_attempted": [],
            "files_downloaded": [],
        }
    )
    resp = await client.get("/api/sessions/detail-1", headers=_auth_header())
    assert resp.status == 200
    data = await resp.json()
    assert data["session_id"] == "detail-1"


# --- Attackers endpoints ---


@pytest.mark.asyncio
async def test_api_attackers_empty(client):
    resp = await client.get("/api/attackers", headers=_auth_header())
    data = await resp.json()
    assert data == []


@pytest.mark.asyncio
async def test_api_attacker_detail_not_found(client):
    resp = await client.get("/api/attackers/99.99.99.99", headers=_auth_header())
    assert resp.status == 404


@pytest.mark.asyncio
async def test_api_attacker_detail_found(client, db):
    await db.update_attacker_profile(
        "10.0.0.1",
        {
            "total_sessions": 3,
            "services_targeted": ["ssh"],
            "threat_score_avg": 5.0,
            "attacker_type": "unknown",
            "geolocation": {},
            "tags": [],
        },
    )
    resp = await client.get("/api/attackers/10.0.0.1", headers=_auth_header())
    assert resp.status == 200
    data = await resp.json()
    assert data["total_sessions"] == 3


# --- Campaigns endpoint ---


@pytest.mark.asyncio
async def test_api_campaigns_empty(client):
    resp = await client.get("/api/campaigns", headers=_auth_header())
    data = await resp.json()
    assert data == []


# --- Alerts endpoint ---


@pytest.mark.asyncio
async def test_api_alerts_empty(client):
    resp = await client.get("/api/alerts", headers=_auth_header())
    data = await resp.json()
    assert data == []


@pytest.mark.asyncio
async def test_api_alerts_with_filter(client, db):
    await db.save_alert("HIGH", "Test high alert")
    await db.save_alert("LOW", "Test low alert")

    resp = await client.get("/api/alerts?level=HIGH", headers=_auth_header())
    data = await resp.json()
    assert len(data) == 1
    assert data[0]["level"] == "HIGH"


# --- Geo endpoint ---


@pytest.mark.asyncio
async def test_api_geo_empty(client):
    resp = await client.get("/api/geo", headers=_auth_header())
    data = await resp.json()
    assert data == []


# --- Pagination ---


@pytest.mark.asyncio
async def test_sessions_pagination(client, db):
    for i in range(10):
        await db.save_session(
            {
                "session_id": f"page-{i}",
                "timestamp": "2024-01-01T00:00:00",
                "source_ip": f"10.0.0.{i}",
                "source_port": 1234,
                "target_service": "ssh",
                "target_port": 22,
                "duration": 10,
                "successful_auth": False,
                "auth_details": {},
                "threat_level": "LOW",
                "threat_score": 3,
                "attacker_type": "unknown",
                "geolocation": {},
                "tags": [],
                "commands_executed": [],
                "credentials_attempted": [],
                "files_downloaded": [],
            }
        )

    resp1 = await client.get("/api/sessions?limit=3&offset=0", headers=_auth_header())
    resp2 = await client.get("/api/sessions?limit=3&offset=3", headers=_auth_header())
    data1 = await resp1.json()
    data2 = await resp2.json()
    assert len(data1) == 3
    assert len(data2) == 3
    assert data1[0]["session_id"] != data2[0]["session_id"]


# --- WebSocket ---


@pytest.mark.asyncio
async def test_websocket_connects(client):
    """WebSocket should connect with valid auth."""
    async with client.ws_connect("/ws", headers=_auth_header()) as ws:
        # Should receive initial stats message
        msg = await ws.receive_json()
        assert msg["type"] == "stats"


@pytest.mark.asyncio
async def test_websocket_requires_auth(client):
    """WebSocket handshake should be rejected without valid auth."""
    from aiohttp import WSServerHandshakeError

    with pytest.raises(WSServerHandshakeError):
        await client.ws_connect("/ws")


@pytest.mark.asyncio
async def test_push_event(dashboard, client):
    """Pushed events should be received by WebSocket clients."""
    import asyncio

    # Start the broadcast task manually since we didn't call start()
    broadcast_task = asyncio.create_task(dashboard._broadcast_events())
    try:
        async with client.ws_connect("/ws", headers=_auth_header()) as ws:
            # Consume the initial stats message
            await ws.receive_json()

            # Push an event
            await dashboard.push_event("new_session", {"ip": "10.0.0.1"})

            # Should receive the event
            msg = await ws.receive_json()
            assert msg["type"] == "new_session"
            assert msg["data"]["ip"] == "10.0.0.1"
            assert "timestamp" in msg
    finally:
        broadcast_task.cancel()
        try:
            await broadcast_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
@pytest.mark.parametrize("bind", ["0.0.0.0", "::", "192.0.2.1"])
async def test_refuses_default_password_on_a_reachable_address(bind):
    server = DashboardServer({"port": 0, "bind_address": bind})
    with pytest.raises(RuntimeError, match="default password"):
        await server.start()


def test_non_ascii_credentials_are_rejected_not_an_error():
    import base64

    server = DashboardServer({"username": "admin", "password": "s3cret"})
    header = "Basic " + base64.b64encode("admin:κωδικός".encode()).decode()
    assert server._credentials_valid(header) is False
