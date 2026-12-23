"""
Dashboard Server
aiohttp-based web server with REST API, WebSocket, and basic auth.
"""

import asyncio
import base64
import hmac
import os
from datetime import datetime
from typing import Dict, Any, Optional, Set

from core.timeutil import utcnow

from aiohttp import web, WSMsgType

DEFAULT_PASSWORD = "changeme123"
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def _safe_int(value: Optional[str], default: int) -> int:
    """Parse an int query parameter, falling back to a default on bad input."""
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class DashboardServer:
    """Real-time honeypot dashboard server."""

    def __init__(self, config: Dict[str, Any], database=None, logger=None):
        self.config = config
        self.db = database
        self.logger = logger
        self.port = config.get("port", 8080)
        self.bind_address = config.get("bind_address", "127.0.0.1")
        self.username = config.get("username", "admin")
        self.password = config.get("password", DEFAULT_PASSWORD)

        self.app: Optional[web.Application] = None
        self.runner: Optional[web.AppRunner] = None
        self.site: Optional[web.TCPSite] = None

        # WebSocket clients
        self._ws_clients: Set[web.WebSocketResponse] = set()
        # Event queue for real-time events
        self.event_queue: asyncio.Queue = asyncio.Queue()

        # In-memory stats cache
        self._live_stats = {
            "active_sessions": 0,
            "connections_today": 0,
        }

    async def start(self):
        """Start the dashboard server."""
        if self.password == DEFAULT_PASSWORD and self.bind_address not in LOOPBACK:
            raise RuntimeError(
                "refusing to expose the dashboard with the default password; "
                "set 'dashboard.password' in the config"
            )
        if self.password == DEFAULT_PASSWORD and self.logger:
            self.logger.warning(
                "Dashboard is using the default password — change "
                "'dashboard.password' in the config before exposing it."
            )

        self.app = web.Application(middlewares=[self._auth_middleware])
        self._setup_routes()

        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, self.bind_address, self.port)
        await self.site.start()

        # Start event broadcaster
        asyncio.create_task(self._broadcast_events())

        if self.logger:
            self.logger.info(
                f"Dashboard running at http://{self.bind_address}:{self.port}"
            )

    async def stop(self):
        """Stop the dashboard server."""
        # Close all WebSocket connections
        for ws in list(self._ws_clients):
            await ws.close()
        if self.runner:
            await self.runner.cleanup()

    def _setup_routes(self):
        """Set up all API and static routes."""
        app = self.app

        # API routes
        app.router.add_get("/api/stats", self._api_stats)
        app.router.add_get("/api/sessions", self._api_sessions)
        app.router.add_get("/api/sessions/{session_id}", self._api_session_detail)
        app.router.add_get("/api/attackers", self._api_attackers)
        app.router.add_get("/api/attackers/{ip}", self._api_attacker_detail)
        app.router.add_get("/api/campaigns", self._api_campaigns)
        app.router.add_get("/api/alerts", self._api_alerts)
        app.router.add_get("/api/geo", self._api_geo)

        # WebSocket
        app.router.add_get("/ws", self._ws_handler)

        # Static files
        static_dir = os.path.join(os.path.dirname(__file__), "static")
        if os.path.isdir(static_dir):
            app.router.add_static("/static", static_dir)

        # Root serves index.html
        app.router.add_get("/", self._serve_index)
        app.router.add_get("", self._serve_index)

    def _credentials_valid(self, auth_header: str) -> bool:
        """Validate a Basic auth header using constant-time comparison."""
        if not auth_header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(auth_header[6:]).decode()
            user, passwd = decoded.split(":", 1)
        except Exception:
            return False
        # Compare both fields with hmac.compare_digest so a wrong username
        # cannot be distinguished from a wrong password by response timing.
        user_ok = hmac.compare_digest(user.encode(), self.username.encode())
        pass_ok = hmac.compare_digest(passwd.encode(), self.password.encode())
        return user_ok and pass_ok

    @web.middleware
    async def _auth_middleware(self, request, handler):
        """Basic auth middleware — applies to the API and the WebSocket.

        Static assets are exempt so the login page can render. Browsers
        replay cached Basic credentials on the same-origin WebSocket
        handshake, so the live feed stays authenticated too.
        """
        if request.path.startswith("/static"):
            return await handler(request)

        if self._credentials_valid(request.headers.get("Authorization", "")):
            return await handler(request)

        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="Honeypot Dashboard"'},
            text="Authentication required",
        )

    async def _serve_index(self, request):
        """Serve the main dashboard page."""
        index_path = os.path.join(os.path.dirname(__file__), "static", "index.html")
        if os.path.exists(index_path):
            return web.FileResponse(index_path)
        return web.Response(text="Dashboard files not found", status=404)

    # --- API Handlers ---

    async def _api_stats(self, request):
        """GET /api/stats — aggregate statistics."""
        if self.db:
            stats = await self.db.get_stats()
        else:
            stats = {}
        stats.update(self._live_stats)
        return web.json_response(stats)

    async def _api_sessions(self, request):
        """GET /api/sessions — list sessions with optional filters."""
        if not self.db:
            return web.json_response([])

        filters = {}
        if "ip" in request.query:
            filters["source_ip"] = request.query["ip"]
        if "service" in request.query:
            filters["target_service"] = request.query["service"]
        if "min_score" in request.query:
            filters["min_threat_score"] = _safe_int(request.query["min_score"], 0)

        limit = max(1, min(_safe_int(request.query.get("limit"), 50), 200))
        offset = max(0, _safe_int(request.query.get("offset"), 0))

        sessions = await self.db.get_sessions(filters, limit=limit, offset=offset)
        return web.json_response(sessions)

    async def _api_session_detail(self, request):
        """GET /api/sessions/{session_id} — single session with commands/creds."""
        session_id = request.match_info["session_id"]
        if not self.db:
            return web.json_response({"error": "no database"}, status=500)
        session = await self.db.get_session(session_id)
        if not session:
            return web.json_response({"error": "not found"}, status=404)
        return web.json_response(session)

    async def _api_attackers(self, request):
        """GET /api/attackers — attacker profiles."""
        if not self.db:
            return web.json_response([])
        limit = max(1, min(_safe_int(request.query.get("limit"), 50), 200))
        attackers = await self.db.get_attackers(limit=limit)
        return web.json_response(attackers)

    async def _api_attacker_detail(self, request):
        """GET /api/attackers/{ip} — single attacker profile."""
        ip = request.match_info["ip"]
        if not self.db:
            return web.json_response({"error": "no database"}, status=500)
        profile = await self.db.get_attacker_profile(ip)
        if not profile:
            return web.json_response({"error": "not found"}, status=404)
        return web.json_response(profile)

    async def _api_campaigns(self, request):
        """GET /api/campaigns — detected campaigns."""
        if not self.db:
            return web.json_response([])
        campaigns = await self.db.get_campaigns()
        return web.json_response(campaigns)

    async def _api_alerts(self, request):
        """GET /api/alerts — alerts with optional level filter."""
        if not self.db:
            return web.json_response([])
        level = request.query.get("level")
        limit = max(1, min(_safe_int(request.query.get("limit"), 50), 200))
        alerts = await self.db.get_alerts(limit=limit, level=level)
        return web.json_response(alerts)

    async def _api_geo(self, request):
        """GET /api/geo — geolocation data for map display."""
        if not self.db:
            return web.json_response([])
        # Get recent sessions with geolocation data
        sessions = await self.db.get_sessions(limit=100)
        geo_data = []
        for s in sessions:
            geo = s.get("geolocation", {})
            if geo and geo.get("latitude") and geo.get("longitude"):
                geo_data.append(
                    {
                        "ip": s["source_ip"],
                        "lat": geo["latitude"],
                        "lon": geo["longitude"],
                        "country": geo.get("country", ""),
                        "city": geo.get("city", ""),
                        "threat_score": s.get("threat_score", 0),
                        "service": s.get("target_service", ""),
                    }
                )
        return web.json_response(geo_data)

    # --- WebSocket ---

    async def _ws_handler(self, request):
        """WebSocket connection handler."""
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        self._ws_clients.add(ws)

        if self.logger:
            self.logger.debug(
                f"WebSocket client connected ({len(self._ws_clients)} total)"
            )

        try:
            # Send initial stats
            if self.db:
                stats = await self.db.get_stats()
                await ws.send_json({"type": "stats", "data": stats})

            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    # Handle client messages (e.g., filter subscriptions)
                    pass
                elif msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
        finally:
            self._ws_clients.discard(ws)

        return ws

    async def push_event(self, event_type: str, data: Dict):
        """Push an event to all WebSocket clients."""
        await self.event_queue.put({"type": event_type, "data": data})

    async def _broadcast_events(self):
        """Background task to broadcast events from the queue."""
        while True:
            try:
                event = await self.event_queue.get()
                event["timestamp"] = utcnow().isoformat()

                dead_clients = set()
                for ws in self._ws_clients:
                    try:
                        await ws.send_json(event)
                    except Exception:
                        dead_clients.add(ws)

                self._ws_clients -= dead_clients
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Event broadcast error: {e}")
