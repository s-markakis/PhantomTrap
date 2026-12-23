"""
HTTP Honeypot
Emulates a vulnerable web server with server personality system,
session cookies, timing variance, dynamic headers, and stateful login.
"""

import asyncio
import hashlib
import json
import random
import time
import uuid
from aiohttp import web
from typing import Optional, Callable, Dict, Any
from datetime import datetime
import base64

from core.timeutil import utcnow


class ServerPersonality:
    """Defines a consistent server personality (Apache, nginx, or IIS)."""

    PERSONALITIES = {
        "apache": {
            "server_header": "Apache/2.4.52 (Ubuntu)",
            "powered_by": "PHP/8.1.2",
            "error_page_generator": "_apache_error",
            "default_page_title": "Apache2 Ubuntu Default Page: It works",
            "directory_style": "apache",
        },
        "nginx": {
            "server_header": "nginx/1.18.0 (Ubuntu)",
            "powered_by": None,
            "error_page_generator": "_nginx_error",
            "default_page_title": "Welcome to nginx!",
            "directory_style": "nginx",
        },
        "iis": {
            "server_header": "Microsoft-IIS/10.0",
            "powered_by": "ASP.NET",
            "error_page_generator": "_iis_error",
            "default_page_title": "IIS Windows Server",
            "directory_style": "iis",
        },
    }

    def __init__(self, personality_type: str = "apache", system_profile=None):
        self.type = personality_type
        self.profile = system_profile
        self.config = self.PERSONALITIES.get(
            personality_type, self.PERSONALITIES["apache"]
        )

        # Override from system_profile if available
        if system_profile:
            if personality_type == "apache":
                self.config["server_header"] = system_profile.apache_version
                self.config["powered_by"] = f"PHP/{system_profile.php_version}"
            elif personality_type == "nginx":
                self.config["server_header"] = system_profile.nginx_version

    def get_headers(self, extra: Dict[str, str] = None) -> Dict[str, str]:
        headers = {"Server": self.config["server_header"]}
        if self.config.get("powered_by"):
            headers["X-Powered-By"] = self.config["powered_by"]
        if extra:
            headers.update(extra)
        return headers

    def get_error_page(self, status_code: int, port: int = 80) -> str:
        generator = getattr(self, self.config["error_page_generator"])
        return generator(status_code, port)

    def get_default_page(self) -> str:
        if self.type == "nginx":
            return self._nginx_welcome()
        elif self.type == "iis":
            return self._iis_welcome()
        return self._apache_welcome()

    # --- Apache ---
    def _apache_welcome(self) -> str:
        return (
            "<!DOCTYPE html><html><head><title>Apache2 Ubuntu Default Page: It works</title>"
            '<style>body{font-family:"DejaVu Sans",sans-serif;background:#fff;color:#333;margin:0;padding:0}'
            '.main{width:800px;margin:0 auto;padding:2em}</style></head><body><div class="main">'
            "<h1>Apache2 Ubuntu Default Page</h1>"
            "<p>This is the default welcome page used to test the correct operation of the Apache2 server "
            "after installation on Ubuntu systems.</p>"
            "<p>If you can read this page, it means that the Apache HTTP server installed at this site is "
            "working properly.</p></div></body></html>"
        )

    def _apache_error(self, code: int, port: int) -> str:
        messages = {
            403: "Forbidden",
            404: "Not Found",
            500: "Internal Server Error",
            502: "Bad Gateway",
            503: "Service Unavailable",
        }
        msg = messages.get(code, "Error")
        return (
            f"<!DOCTYPE html><html><head><title>{code} {msg}</title></head><body>"
            f"<h1>{msg}</h1><p>The requested URL was not found on this server.</p><hr>"
            f'<address>{self.config["server_header"]} Server at localhost Port {port}</address>'
            f"</body></html>"
        )

    # --- nginx ---
    def _nginx_welcome(self) -> str:
        return (
            "<!DOCTYPE html><html><head><title>Welcome to nginx!</title>"
            "<style>body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif}</style>"
            "</head><body><h1>Welcome to nginx!</h1>"
            "<p>If you see this page, the nginx web server is successfully installed and working. "
            "Further configuration is required.</p>"
            "<p><em>Thank you for using nginx.</em></p></body></html>"
        )

    def _nginx_error(self, code: int, port: int) -> str:
        messages = {
            403: "Forbidden",
            404: "Not Found",
            500: "Internal Server Error",
            502: "Bad Gateway",
            503: "Service Temporarily Unavailable",
        }
        msg = messages.get(code, "Error")
        return (
            f"<html><head><title>{code} {msg}</title></head>"
            f"<body><center><h1>{code} {msg}</h1></center>"
            f'<hr><center>{self.config["server_header"]}</center></body></html>'
        )

    # --- IIS ---
    def _iis_welcome(self) -> str:
        return (
            "<!DOCTYPE html><html><head><title>IIS Windows Server</title></head>"
            '<body><div style="text-align:center"><img src="/iisstart.png" alt="IIS">'
            "</div></body></html>"
        )

    def _iis_error(self, code: int, port: int) -> str:
        messages = {403: "Forbidden", 404: "Not Found", 500: "Internal Server Error"}
        msg = messages.get(code, "Error")
        return (
            f"<!DOCTYPE html><html><head><title>{msg} - {code}</title></head><body>"
            f"<h2>{code} - {msg}</h2><h3>The resource you are looking for has been removed, "
            f"had its name changed, or is temporarily unavailable.</h3></body></html>"
        )


# Common attack paths that get special responses
ATTACK_PATHS = {
    "/wp-admin",
    "/wp-login.php",
    "/wp-admin/",
    "/administrator",
    "/admin",
    "/admin/",
    "/phpmyadmin",
    "/phpmyadmin/",
    "/pma",
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/config.php",
    "/wp-config.php",
    "/wp-config.php.bak",
    "/phpinfo.php",
    "/info.php",
    "/shell.php",
    "/cmd.php",
    "/c99.php",
    "/api/v1/",
    "/api/",
    "/xmlrpc.php",
    "/solr/",
    "/actuator",
    "/actuator/env",
}

FAKE_ENV_FILE = """APP_NAME=MyApp
APP_ENV=production
APP_KEY=base64:k3yS3cr3tH3r3V3ryL0ng==
APP_DEBUG=true
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=myapp
DB_USERNAME=root
DB_PASSWORD=s3cretDbP@ss!
MAIL_DRIVER=smtp
MAIL_HOST=smtp.mailtrap.io
MAIL_USERNAME=null
MAIL_PASSWORD=null
"""

FAKE_DASHBOARD_PAGE = """<!DOCTYPE html>
<html><head><title>Dashboard</title></head><body>
<h2>Admin Dashboard</h2>
<p>Welcome, admin. Last login: {last_login}</p>
<ul>
<li>Users: 1,247</li>
<li>Orders: 3,891</li>
<li>Revenue: $142,583</li>
</ul>
<a href="/admin/logout">Logout</a>
</body></html>"""


class HTTPHoneypot:
    """HTTP Honeypot Service with server personality and session tracking."""

    def __init__(self, config: Dict[str, Any], logger, system_profile=None):
        self.config = config
        self.logger = logger
        self.port = config.get("port", 80)
        self.bind_address = config.get("bind_address", "0.0.0.0")
        self.system_profile = system_profile

        personality_type = config.get("personality", "apache")
        if system_profile:
            personality_type = system_profile.server_personality
        self.personality = ServerPersonality(personality_type, system_profile)

        self.app: Optional[web.Application] = None
        self.runner: Optional[web.AppRunner] = None
        self.site: Optional[web.TCPSite] = None

        # Callbacks (set by manager)
        self.on_connection: Optional[Callable] = None
        self.on_authentication: Optional[Callable] = None
        self.on_command: Optional[Callable] = None
        self.on_file_download: Optional[Callable] = None
        self.on_session_end: Optional[Callable] = None

        self.sessions: Dict[str, Any] = {}
        # IP -> session cookie -> request history
        self._session_cookies: Dict[str, str] = {}
        self._authenticated_cookies: set = set()
        # IP -> manager session_id. HTTP has no disconnect to end a session on,
        # so one lasts until the client has been idle for this long.
        self._ip_sessions: Dict[str, str] = {}
        self._last_seen: Dict[str, float] = {}
        self.session_idle_seconds = config.get("session_idle_seconds", 300)
        self.max_upload_bytes = config.get("max_upload_bytes", 10 * 1024 * 1024)
        self._reaper: Optional[asyncio.Task] = None

        # Login credentials that grant access
        self._valid_logins = config.get(
            "valid_logins",
            [
                ("admin", "admin123"),
                ("admin", "password"),
                ("root", "toor"),
                ("administrator", "admin"),
            ],
        )

    async def start(self):
        self.logger.info(f"Starting HTTP honeypot on {self.bind_address}:{self.port}")
        self.app = web.Application()
        self.app.router.add_route("*", "/{path_info:.*}", self._handle_request)
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, self.bind_address, self.port)
        await self.site.start()
        self._reaper = asyncio.create_task(self._reap_idle_sessions())
        self.logger.info(f"HTTP honeypot listening on port {self.port}")

    async def _reap_idle_sessions(self):
        while True:
            await asyncio.sleep(max(1, self.session_idle_seconds / 4))
            await self.expire_sessions(self.session_idle_seconds)

    async def expire_sessions(self, idle_seconds: float):
        """End every session whose client has been quiet for ``idle_seconds``."""
        cutoff = time.monotonic() - idle_seconds
        for ip in [ip for ip, seen in self._last_seen.items() if seen <= cutoff]:
            del self._last_seen[ip]
            session_id = self._ip_sessions.pop(ip, None)
            if session_id and self.on_session_end:
                try:
                    await self.on_session_end(session_id)
                except Exception as e:
                    self.logger.error(f"Failed to end HTTP session: {e}")

    async def stop(self):
        if self._reaper:
            self._reaper.cancel()
        await self.expire_sessions(0)
        if self.runner:
            await self.runner.cleanup()
            self.logger.info("HTTP honeypot stopped")

    def _get_or_create_session_cookie(self, request: web.Request) -> str:
        """Get existing session cookie or create new one."""
        cookies = request.cookies
        session_cookie = cookies.get("PHPSESSID") or cookies.get("session")
        if not session_cookie:
            session_cookie = hashlib.md5(
                f"{request.remote}:{uuid.uuid4()}".encode()
            ).hexdigest()
        return session_cookie

    async def _handle_request(self, request: web.Request) -> web.Response:
        ip = request.remote
        path = request.path
        method = request.method
        session_cookie = self._get_or_create_session_cookie(request)

        # Log as command
        command_str = f"{method} {path}"
        if request.query_string:
            command_str += f"?{request.query_string}"

        self.logger.info(f"HTTP {command_str} from {ip}")

        # Create/track session
        session_id = self._ip_sessions.get(ip)
        self._last_seen[ip] = time.monotonic()

        if not session_id:
            if self.on_connection:
                from core.manager import HoneypotSession

                session = HoneypotSession(ip, 0, "http", self.port)
                session_id = session.session_id
                self._ip_sessions[ip] = session_id
                if await self.on_connection(session) is False:
                    self._ip_sessions.pop(ip, None)
                    self._last_seen.pop(ip, None)
                    if request.transport:
                        request.transport.abort()
                    return web.Response()

        if self.on_command:
            await self.on_command(session_id, command_str)

        # Check Basic Auth
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth_header[6:]).decode(
                    "utf-8", errors="replace"
                )
                if ":" in decoded:
                    username, password = decoded.split(":", 1)
                    self.logger.info(
                        f"HTTP Basic Auth: {username}:{password} from {ip}"
                    )
                    if self.on_authentication:
                        await self.on_authentication(
                            session_id, username, password, False
                        )
            except Exception:
                pass

        # Handle POST
        if method == "POST":
            await self._handle_post(request, ip, session_id, session_cookie)

        # Timing variance
        delay = random.uniform(0.02, 0.08)
        if method == "POST":
            delay = random.uniform(0.05, 0.15)
        await asyncio.sleep(delay)

        # Build response
        response = self._build_response(path, method, request, session_cookie)
        return response

    async def _read_upload(self, part) -> bytes:
        """Read one uploaded file, keeping at most ``max_upload_bytes`` of it."""
        data = bytearray()
        while len(data) < self.max_upload_bytes:
            chunk = await part.read_chunk(65536)
            if not chunk:
                break
            data += chunk
        return bytes(data[: self.max_upload_bytes])

    async def _handle_post(
        self, request: web.Request, ip: str, session_id: str, session_cookie: str
    ):
        content_type = request.content_type or ""

        if "multipart/form-data" in content_type:
            try:
                reader = await request.multipart()
                async for part in reader:
                    if part.filename:
                        file_data = await self._read_upload(part)
                        self.logger.warning(
                            f"File upload from {ip}: {part.filename} ({len(file_data)} bytes)"
                        )
                        if self.on_file_download:
                            await self.on_file_download(
                                session_id, f"upload://{part.filename}", file_data
                            )
            except Exception:
                pass

        elif "application/x-www-form-urlencoded" in content_type:
            try:
                post_data = await request.post()
                form_dict = {k: v for k, v in post_data.items()}

                username = (
                    form_dict.get("username")
                    or form_dict.get("user")
                    or form_dict.get("login")
                )
                password = (
                    form_dict.get("password")
                    or form_dict.get("pass")
                    or form_dict.get("passwd")
                )

                if username and password:
                    self.logger.info(
                        f"HTTP form login: {username}:{password} from {ip}"
                    )
                    valid_logins = [tuple(c) for c in self._valid_logins]
                    success = (str(username), str(password)) in valid_logins
                    if success:
                        self._authenticated_cookies.add(session_cookie)
                    if self.on_authentication:
                        await self.on_authentication(
                            session_id, str(username), str(password), success
                        )

                if self.on_command:
                    await self.on_command(
                        session_id,
                        f"POST form data: {json.dumps(form_dict, default=str)}",
                    )
            except Exception:
                pass

        elif "application/json" in content_type:
            try:
                json_data = await request.json()
                if self.on_command:
                    await self.on_command(
                        session_id, f"POST JSON: {json.dumps(json_data, default=str)}"
                    )
            except Exception:
                pass

    def _build_response(
        self, path: str, method: str, request: web.Request, session_cookie: str
    ) -> web.Response:
        # Dynamic headers
        etag = hashlib.md5(f"{path}:{int(time.time()/3600)}".encode()).hexdigest()[:16]
        extra_headers = {
            "ETag": f'"{etag}"',
            "X-Request-ID": uuid.uuid4().hex[:16],
            "Cache-Control": (
                "no-cache, no-store, must-revalidate"
                if path.startswith("/admin")
                else "max-age=3600"
            ),
        }

        # Add fake Last-Modified
        from datetime import timedelta

        last_mod = utcnow() - timedelta(days=random.randint(1, 90))
        extra_headers["Last-Modified"] = last_mod.strftime("%a, %d %b %Y %H:%M:%S GMT")

        headers = self.personality.get_headers(extra_headers)
        cookie_header = f"PHPSESSID={session_cookie}; Path=/; HttpOnly"

        # Root path
        if path == "/" or path == "":
            return web.Response(
                text=self.personality.get_default_page(),
                content_type="text/html",
                headers={**headers, "Set-Cookie": cookie_header},
            )

        # Login pages
        if path in (
            "/admin",
            "/admin/",
            "/wp-admin",
            "/wp-admin/",
            "/administrator",
            "/wp-login.php",
        ):
            # Check if already authenticated
            if session_cookie in self._authenticated_cookies:
                return web.Response(
                    text=FAKE_DASHBOARD_PAGE.format(
                        last_login=utcnow().strftime("%Y-%m-%d %H:%M:%S")
                    ),
                    content_type="text/html",
                    headers={**headers, "Set-Cookie": cookie_header},
                )
            return web.Response(
                text=self._login_page(),
                content_type="text/html",
                headers={**headers, "Set-Cookie": cookie_header},
            )

        # Login form POST
        if path in ("/admin/login", "/wp-login.php") and method == "POST":
            if session_cookie in self._authenticated_cookies:
                # Successful login -> redirect to dashboard
                raise web.HTTPFound(
                    "/admin/", headers={**headers, "Set-Cookie": cookie_header}
                )
            return web.Response(
                text=self._login_page(error="Invalid username or password"),
                content_type="text/html",
                headers={**headers, "Set-Cookie": cookie_header},
            )

        # .env file
        if path == "/.env":
            return web.Response(
                text=FAKE_ENV_FILE, content_type="text/plain", headers=headers
            )

        # phpinfo
        if path in ("/phpinfo.php", "/info.php"):
            return web.Response(
                text=self._phpinfo_page(), content_type="text/html", headers=headers
            )

        # Directory listing
        if path in ("/backup", "/backup/", "/uploads", "/uploads/"):
            return web.Response(
                text=self._directory_listing(path),
                content_type="text/html",
                headers=headers,
            )

        # Git config
        if path in ("/.git/config", "/.git/HEAD"):
            if path.endswith("HEAD"):
                return web.Response(
                    text="ref: refs/heads/main\n",
                    content_type="text/plain",
                    headers=headers,
                )
            return web.Response(
                text="[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
                content_type="text/plain",
                headers=headers,
            )

        # phpMyAdmin
        if path in ("/phpmyadmin", "/phpmyadmin/", "/pma"):
            return web.Response(
                text=self._login_page().replace("Admin Login", "phpMyAdmin"),
                content_type="text/html",
                headers=headers,
            )

        # API endpoints
        if path.startswith("/api/"):
            return web.Response(
                text=json.dumps(
                    {"error": "unauthorized", "message": "Invalid API key"}
                ),
                content_type="application/json",
                status=401,
                headers=headers,
            )

        # Actuator
        if path in ("/actuator", "/actuator/env"):
            return web.Response(
                text=json.dumps({"status": "UP"}),
                content_type="application/json",
                headers=headers,
            )

        # Error pages using personality
        return web.Response(
            text=self.personality.get_error_page(404, self.port),
            content_type="text/html",
            status=404,
            headers=headers,
        )

    def _login_page(self, error: str = None) -> str:
        error_html = f'<p style="color:red">{error}</p>' if error else ""
        return (
            "<!DOCTYPE html><html><head><title>Login</title>"
            "<style>body{font-family:sans-serif;display:flex;justify-content:center;align-items:center;"
            "min-height:100vh;margin:0;background:#f5f5f5}"
            ".login-box{background:#fff;padding:2em;border-radius:8px;box-shadow:0 2px 10px rgba(0,0,0,0.1);"
            "width:320px}input{width:100%;padding:8px;margin:8px 0;box-sizing:border-box;border:1px solid #ddd;"
            "border-radius:4px}input[type=submit]{background:#007bff;color:#fff;border:none;cursor:pointer;"
            "padding:10px}input[type=submit]:hover{background:#0056b3}</style></head>"
            '<body><div class="login-box"><h2>Admin Login</h2>'
            f"{error_html}"
            '<form method="POST" action="/admin/login">'
            '<label>Username:</label><input type="text" name="username">'
            '<label>Password:</label><input type="password" name="password">'
            '<input type="submit" value="Login">'
            "</form></div></body></html>"
        )

    def _phpinfo_page(self) -> str:
        hostname = self.system_profile.hostname if self.system_profile else "server"
        kernel = (
            self.system_profile.kernel_version
            if self.system_profile
            else "5.15.0-56-generic"
        )
        php_ver = self.system_profile.php_version if self.system_profile else "8.1.2"
        return (
            f"<!DOCTYPE html><html><head><title>phpinfo()</title>"
            f"<style>body{{background:#fff;color:#000;font-family:sans-serif}}"
            f"table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #999;padding:4px}}"
            f"th{{background:#9999cc;text-align:left}}h1{{background:#9999cc;margin:0;padding:1em}}</style>"
            f"</head><body>"
            f"<h1>PHP Version {php_ver}</h1>"
            f"<table>"
            f"<tr><th>System</th><td>Linux {hostname} {kernel} #1 SMP x86_64</td></tr>"
            f"<tr><th>Server API</th><td>Apache 2.0 Handler</td></tr>"
            f"<tr><th>Document Root</th><td>/var/www/html</td></tr>"
            f"<tr><th>PHP Version</th><td>{php_ver}</td></tr>"
            f'<tr><th>Server Software</th><td>{self.personality.config["server_header"]}</td></tr>'
            f"<tr><th>Server Name</th><td>{hostname}</td></tr>"
            f"<tr><th>loaded_extensions</th><td>Core, date, json, mysql, pdo, session, tokenizer, xml</td></tr>"
            f"</table></body></html>"
        )

    def _directory_listing(self, path: str) -> str:
        server = self.personality.config["server_header"]
        return (
            f"<!DOCTYPE html><html><head><title>Index of {path}</title></head><body>"
            f"<h1>Index of {path}</h1><pre>"
            f'<a href="../">../</a>\n'
            f'<a href="backup/">backup/</a>                  2024-01-15 10:30    -\n'
            f'<a href="config/">config/</a>                  2024-01-10 08:15    -\n'
            f'<a href="uploads/">uploads/</a>                 2024-02-01 14:22    -\n'
            f'<a href=".env">.env</a>                         2024-01-05 09:00  1024\n'
            f'<a href="wp-config.php">wp-config.php</a>            2024-01-20 11:45  3072\n'
            f"</pre><hr><address>{server} Server at localhost Port {self.port}</address>"
            f"</body></html>"
        )


if __name__ == "__main__":
    import logging

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("HTTPHoneypot")

    config = {"port": 8080, "bind_address": "0.0.0.0"}
    honeypot = HTTPHoneypot(config, logger)

    async def test():
        await honeypot.start()
        print("\n[*] HTTP Honeypot running on port 8080")
        print("[*] Try: curl http://localhost:8080/wp-admin")
        print("[*] Press Ctrl+C to stop\n")
        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            await honeypot.stop()

    asyncio.run(test())
