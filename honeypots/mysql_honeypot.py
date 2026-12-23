"""
MySQL Honeypot
Emulates MySQL server with extended protocol commands, realistic SHOW responses,
per-database tables, information_schema queries, and proper error codes.
"""

import asyncio
import hashlib
import os
import random
import struct
from typing import Optional, Callable, Dict, Any, List
from datetime import datetime


# MySQL protocol constants
MYSQL_CHARSET = 0x21  # utf8_general_ci
MYSQL_STATUS_AUTOCOMMIT = 0x0002

# Capability flags
CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_FOUND_ROWS = 0x00000002
CLIENT_LONG_FLAG = 0x00000004
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_PLUGIN_AUTH = 0x00080000

SERVER_CAPABILITIES = (
    CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_SECURE_CONNECTION
    | CLIENT_PLUGIN_AUTH
)

# Fake database schemas
FAKE_DATABASES = [
    "information_schema",
    "mysql",
    "performance_schema",
    "webapp",
    "customers",
]

FAKE_DB_TABLES = {
    "webapp": [
        "users",
        "orders",
        "sessions",
        "config",
        "payments",
        "products",
        "categories",
    ],
    "customers": ["contacts", "invoices", "addresses", "subscriptions"],
    "mysql": ["user", "db", "plugin", "tables_priv", "columns_priv", "global_grants"],
    "information_schema": [
        "tables",
        "columns",
        "schemata",
        "key_column_usage",
        "table_constraints",
        "statistics",
        "character_sets",
    ],
    "performance_schema": [
        "events_statements_summary_by_digest",
        "threads",
        "mutex_instances",
    ],
}

FAKE_USERS_DATA = [
    {
        "id": "1",
        "username": "admin",
        "email": "admin@example.com",
        "role": "administrator",
        "status": "active",
    },
    {
        "id": "2",
        "username": "user1",
        "email": "user1@example.com",
        "role": "user",
        "status": "active",
    },
    {
        "id": "3",
        "username": "support",
        "email": "support@example.com",
        "role": "moderator",
        "status": "active",
    },
    {
        "id": "4",
        "username": "john.doe",
        "email": "john@example.com",
        "role": "user",
        "status": "inactive",
    },
    {
        "id": "5",
        "username": "jane.smith",
        "email": "jane@example.com",
        "role": "user",
        "status": "active",
    },
]

FAKE_ENGINES = [
    (
        "InnoDB",
        "DEFAULT",
        "Supports transactions, row-level locking, and foreign keys",
        "YES",
        "YES",
        "YES",
    ),
    (
        "MyISAM",
        "YES",
        "Non-transactional engine with good read performance",
        "NO",
        "NO",
        "NO",
    ),
    (
        "MEMORY",
        "YES",
        "Hash based, stored in memory, useful for temporary tables",
        "NO",
        "NO",
        "NO",
    ),
    ("CSV", "YES", "CSV storage engine", "NO", "NO", "NO"),
    ("ARCHIVE", "YES", "Archive storage engine", "NO", "NO", "NO"),
    ("BLACKHOLE", "YES", "/dev/null storage engine", "NO", "NO", "NO"),
    ("FEDERATED", "NO", "Federated MySQL storage engine", None, None, None),
    ("PERFORMANCE_SCHEMA", "YES", "Performance Schema", "NO", "NO", "NO"),
]

FAKE_VARIABLES = {
    "auto_increment_increment": "1",
    "auto_increment_offset": "1",
    "character_set_client": "utf8mb4",
    "character_set_connection": "utf8mb4",
    "character_set_database": "utf8mb4",
    "character_set_results": "utf8mb4",
    "character_set_server": "utf8mb4",
    "collation_connection": "utf8mb4_general_ci",
    "collation_database": "utf8mb4_general_ci",
    "collation_server": "utf8mb4_general_ci",
    "connect_timeout": "10",
    "datadir": "/var/lib/mysql/",
    "default_storage_engine": "InnoDB",
    "hostname": "localhost",
    "innodb_buffer_pool_size": "134217728",
    "innodb_log_file_size": "50331648",
    "innodb_version": "5.7.33",
    "log_error": "/var/log/mysql/error.log",
    "lower_case_table_names": "0",
    "max_allowed_packet": "67108864",
    "max_connections": "151",
    "port": "3306",
    "query_cache_size": "1048576",
    "server_id": "1",
    "skip_networking": "OFF",
    "socket": "/var/run/mysqld/mysqld.sock",
    "sql_mode": "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION",
    "tmpdir": "/tmp",
    "version": "5.7.33",
    "version_comment": "(Ubuntu)",
    "version_compile_machine": "x86_64",
    "version_compile_os": "Linux",
    "wait_timeout": "28800",
}


def _make_packet(sequence_id: int, payload: bytes) -> bytes:
    """Build a MySQL protocol packet: 3-byte length + 1-byte seq + payload"""
    length = len(payload)
    header = struct.pack("<I", length)[:3] + bytes([sequence_id])
    return header + payload


def _build_greeting_packet(
    salt: bytes,
    connection_id: int = 42,
    server_version: bytes = b"5.7.33-0ubuntu0.18.04.1",
) -> bytes:
    """Build the MySQL initial handshake (greeting) packet."""
    payload = bytearray()
    payload.append(10)
    payload.extend(server_version + b"\x00")
    payload.extend(struct.pack("<I", connection_id))
    payload.extend(salt[:8])
    payload.append(0x00)
    payload.extend(struct.pack("<H", SERVER_CAPABILITIES & 0xFFFF))
    payload.append(MYSQL_CHARSET)
    payload.extend(struct.pack("<H", MYSQL_STATUS_AUTOCOMMIT))
    payload.extend(struct.pack("<H", (SERVER_CAPABILITIES >> 16) & 0xFFFF))
    payload.append(21)
    payload.extend(b"\x00" * 10)
    payload.extend(salt[8:20])
    payload.append(0x00)
    payload.extend(b"mysql_native_password\x00")
    return _make_packet(0, bytes(payload))


def _build_ok_packet(
    sequence_id: int, affected_rows: int = 0, last_insert_id: int = 0
) -> bytes:
    """Build a MySQL OK packet."""
    payload = bytearray()
    payload.append(0x00)
    payload.append(affected_rows & 0xFF)
    payload.append(last_insert_id & 0xFF)
    payload.extend(struct.pack("<H", MYSQL_STATUS_AUTOCOMMIT))
    payload.extend(struct.pack("<H", 0))
    return _make_packet(sequence_id, bytes(payload))


def _build_error_packet(
    sequence_id: int, code: int, message: str, sqlstate: str = "HY000"
) -> bytes:
    """Build a MySQL ERR packet with proper error code."""
    payload = bytearray()
    payload.append(0xFF)
    payload.extend(struct.pack("<H", code))
    payload.extend(b"#")
    payload.extend(sqlstate.encode("utf-8")[:5].ljust(5, b"0"))
    payload.extend(message.encode("utf-8"))
    return _make_packet(sequence_id, bytes(payload))


def _build_resultset(sequence_id: int, columns: list, rows: list) -> bytes:
    """Build a simple MySQL resultset response."""
    packets = bytearray()
    seq = sequence_id

    packets.extend(_make_packet(seq, bytes([len(columns)])))
    seq += 1

    for col_name in columns:
        col_def = bytearray()
        for field_val in [b"def", b"", b"", b"", col_name.encode(), col_name.encode()]:
            col_def.append(len(field_val))
            col_def.extend(field_val)
        col_def.extend(struct.pack("<HiBHBH", MYSQL_CHARSET, 255, 0xFD, 0, 0, 0))
        packets.extend(_make_packet(seq, bytes(col_def)))
        seq += 1

    eof = struct.pack("<BHH", 0xFE, 0, MYSQL_STATUS_AUTOCOMMIT)
    packets.extend(_make_packet(seq, eof))
    seq += 1

    for row in rows:
        row_data = bytearray()
        for val in row:
            if val is None:
                row_data.append(0xFB)  # NULL
            else:
                encoded = str(val).encode("utf-8")
                row_data.append(len(encoded))
                row_data.extend(encoded)
        packets.extend(_make_packet(seq, bytes(row_data)))
        seq += 1

    packets.extend(_make_packet(seq, eof))
    return bytes(packets)


def _build_statistics_response(sequence_id: int) -> bytes:
    """Build COM_STATISTICS response (plain text, no packet framing beyond MySQL packet)."""
    uptime = random.randint(86400, 86400 * 180)
    threads = random.randint(1, 10)
    questions = random.randint(10000, 500000)
    slow = random.randint(0, 100)
    opens = random.randint(100, 5000)
    flush = random.randint(1, 50)
    open_tables = random.randint(50, 300)
    qps = questions / max(uptime, 1)
    text = (
        f"Uptime: {uptime}  Threads: {threads}  Questions: {questions}  "
        f"Slow queries: {slow}  Opens: {opens}  Flush tables: {flush}  "
        f"Open tables: {open_tables}  Queries per second avg: {qps:.3f}"
    )
    return _make_packet(sequence_id, text.encode("utf-8"))


class MySQLClientHandler:
    """Handles a single MySQL client connection."""

    def __init__(
        self,
        honeypot: "MySQLHoneypot",
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        connection_id: int,
    ):
        self.honeypot = honeypot
        self.reader = reader
        self.writer = writer
        self.connection_id = connection_id
        self.salt = os.urandom(20)
        self.username: Optional[str] = None
        self.database: Optional[str] = None
        self.session_id: Optional[str] = None
        self._server_version = honeypot.server_version

    async def handle(self):
        """Run the full connection lifecycle."""
        peername = self.writer.get_extra_info("peername")
        ip = peername[0] if peername else "unknown"
        port = peername[1] if peername else 0

        try:
            # Before the login is read, so its credentials have a session.
            if self.honeypot.on_connection:
                from core.manager import HoneypotSession

                session = HoneypotSession(ip, port, "mysql", self.honeypot.port)
                if await self.honeypot.on_connection(session) is False:
                    return
                self.session_id = session.session_id
                self.honeypot.sessions[session.session_id] = session

            greeting = _build_greeting_packet(
                self.salt, self.connection_id, self._server_version
            )
            self.writer.write(greeting)
            await self.writer.drain()

            auth_data = await self._read_packet()
            if auth_data is None:
                return

            self._parse_auth(auth_data, ip)

            self.writer.write(_build_ok_packet(2))
            await self.writer.drain()

            # Command loop
            while True:
                packet = await self._read_packet()
                if packet is None:
                    break
                if len(packet) < 1:
                    break

                cmd_type = packet[0]

                if cmd_type == 0x01:  # COM_QUIT
                    break
                elif cmd_type == 0x03:  # COM_QUERY
                    query = packet[1:].decode("utf-8", errors="replace").strip()
                    await self._handle_query(query, ip)
                elif cmd_type == 0x02:  # COM_INIT_DB
                    db = packet[1:].decode("utf-8", errors="replace").strip()
                    await self._handle_use_db(db, ip)
                elif cmd_type == 0x0E:  # COM_PING
                    self.writer.write(_build_ok_packet(1))
                    await self.writer.drain()
                elif cmd_type == 0x09:  # COM_STATISTICS
                    self.writer.write(_build_statistics_response(1))
                    await self.writer.drain()
                elif cmd_type == 0x04:  # COM_FIELD_LIST
                    table = packet[1:].decode("utf-8", errors="replace").strip("\x00")
                    self.honeypot.logger.info(
                        f"MySQL COM_FIELD_LIST: {table} from {ip}"
                    )
                    eof = struct.pack("<BHH", 0xFE, 0, MYSQL_STATUS_AUTOCOMMIT)
                    self.writer.write(_make_packet(1, eof))
                    await self.writer.drain()
                elif cmd_type == 0x16:  # COM_STMT_PREPARE
                    query = packet[1:].decode("utf-8", errors="replace").strip()
                    self.honeypot.logger.info(
                        f"MySQL COM_STMT_PREPARE: {query} from {ip}"
                    )
                    if self.honeypot.on_command:
                        await self.honeypot.on_command(
                            self.session_id, f"PREPARE: {query}"
                        )
                    # Send OK for prepare with statement_id=1
                    resp = bytearray()
                    resp.append(0x00)  # status
                    resp.extend(struct.pack("<I", 1))  # statement_id
                    resp.extend(struct.pack("<H", 0))  # num_columns
                    resp.extend(struct.pack("<H", 0))  # num_params
                    resp.append(0x00)  # filler
                    resp.extend(struct.pack("<H", 0))  # warning_count
                    self.writer.write(_make_packet(1, bytes(resp)))
                    await self.writer.drain()
                elif cmd_type == 0x17:  # COM_STMT_EXECUTE
                    self.honeypot.logger.info(f"MySQL COM_STMT_EXECUTE from {ip}")
                    if self.honeypot.on_command:
                        await self.honeypot.on_command(self.session_id, "STMT_EXECUTE")
                    self.writer.write(_build_ok_packet(1))
                    await self.writer.drain()
                elif cmd_type == 0x19:  # COM_STMT_CLOSE
                    pass  # No response needed
                else:
                    self.writer.write(_build_ok_packet(1))
                    await self.writer.drain()

        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            # End session
            self.honeypot.sessions.pop(self.session_id, None)
            if self.session_id and self.honeypot.on_session_end:
                try:
                    await self.honeypot.on_session_end(self.session_id)
                except Exception:
                    pass
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass

    async def _read_packet(self) -> Optional[bytes]:
        try:
            header = await self.reader.readexactly(4)
        except (asyncio.IncompleteReadError, ConnectionResetError):
            return None
        length = header[0] | (header[1] << 8) | (header[2] << 16)
        if length == 0:
            return b""
        if length > 16 * 1024 * 1024:
            return None
        try:
            payload = await self.reader.readexactly(length)
        except (asyncio.IncompleteReadError, ConnectionResetError):
            return None
        return payload

    def _parse_auth(self, data: bytes, ip: str):
        if len(data) < 32:
            return
        offset = 4 + 4 + 1 + 23
        end = data.index(0x00, offset) if 0x00 in data[offset:] else len(data)
        self.username = data[offset:end].decode("utf-8", errors="replace")
        offset = end + 1
        password_display = "<hashed>"
        if offset < len(data):
            auth_len = data[offset]
            offset += 1
            if auth_len > 0 and offset + auth_len <= len(data):
                offset += auth_len
        if offset < len(data) and 0x00 in data[offset:]:
            db_end = data.index(0x00, offset)
            self.database = data[offset:db_end].decode("utf-8", errors="replace")

        self.honeypot.logger.info(
            f"MySQL auth: user={self.username} db={self.database} from {ip}"
        )

        if self.honeypot.on_authentication:
            asyncio.create_task(
                self.honeypot.on_authentication(
                    self.session_id, self.username or "", password_display, True
                )
            )

    async def _handle_use_db(self, db: str, ip: str):
        db_clean = db.strip("`; ")
        if db_clean in FAKE_DATABASES:
            self.database = db_clean
            self.honeypot.logger.info(f"MySQL USE {db_clean} from {ip}")
            if self.honeypot.on_command:
                await self.honeypot.on_command(self.session_id, f"USE {db_clean}")
            self.writer.write(_build_ok_packet(1))
        else:
            self.writer.write(
                _build_error_packet(1, 1049, f"Unknown database '{db_clean}'", "42000")
            )
        await self.writer.drain()

    async def _handle_query(self, query: str, ip: str):
        self.honeypot.logger.info(f"MySQL query from {ip}: {query}")
        if self.honeypot.on_command:
            await self.honeypot.on_command(self.session_id, query)

        query_upper = query.upper().strip().rstrip(";")

        # SHOW DATABASES
        if query_upper == "SHOW DATABASES":
            rows = [[db] for db in FAKE_DATABASES]
            self.writer.write(_build_resultset(1, ["Database"], rows))
            await self.writer.drain()
            return

        # SHOW TABLES
        if query_upper == "SHOW TABLES":
            db = self.database or "webapp"
            tables = FAKE_DB_TABLES.get(db, ["unknown_table"])
            col_name = f"Tables_in_{db}"
            self.writer.write(_build_resultset(1, [col_name], [[t] for t in tables]))
            await self.writer.drain()
            return

        # SHOW ENGINES
        if query_upper == "SHOW ENGINES":
            cols = ["Engine", "Support", "Comment", "Transactions", "XA", "Savepoints"]
            rows = [list(e) for e in FAKE_ENGINES]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # SHOW VARIABLES
        if query_upper.startswith("SHOW VARIABLES") or query_upper.startswith(
            "SHOW GLOBAL VARIABLES"
        ):
            like_pattern = None
            if "LIKE" in query_upper:
                import re

                m = re.search(r"LIKE\s+'([^']+)'", query, re.IGNORECASE)
                if m:
                    like_pattern = m.group(1).replace("%", ".*")

            rows = []
            for k, v in sorted(FAKE_VARIABLES.items()):
                if like_pattern:
                    import re as re2

                    if not re2.match(like_pattern, k, re2.IGNORECASE):
                        continue
                rows.append([k, v])
            self.writer.write(_build_resultset(1, ["Variable_name", "Value"], rows))
            await self.writer.drain()
            return

        # SHOW STATUS
        if query_upper.startswith("SHOW STATUS") or query_upper.startswith(
            "SHOW GLOBAL STATUS"
        ):
            status_vars = {
                "Aborted_clients": str(random.randint(0, 50)),
                "Aborted_connects": str(random.randint(0, 100)),
                "Bytes_received": str(random.randint(100000, 10000000)),
                "Bytes_sent": str(random.randint(500000, 50000000)),
                "Connections": str(random.randint(100, 10000)),
                "Created_tmp_disk_tables": str(random.randint(0, 500)),
                "Innodb_buffer_pool_pages_data": str(random.randint(100, 8000)),
                "Innodb_rows_read": str(random.randint(10000, 1000000)),
                "Innodb_rows_inserted": str(random.randint(1000, 100000)),
                "Max_used_connections": str(random.randint(5, 50)),
                "Open_tables": str(random.randint(50, 300)),
                "Queries": str(random.randint(10000, 500000)),
                "Questions": str(random.randint(10000, 500000)),
                "Slow_queries": str(random.randint(0, 100)),
                "Threads_connected": str(random.randint(1, 10)),
                "Threads_running": str(random.randint(1, 5)),
                "Uptime": str(random.randint(86400, 86400 * 180)),
                "Uptime_since_flush_status": str(random.randint(86400, 86400 * 180)),
            }
            rows = [[k, v] for k, v in sorted(status_vars.items())]
            self.writer.write(_build_resultset(1, ["Variable_name", "Value"], rows))
            await self.writer.drain()
            return

        # SHOW COLLATION
        if query_upper.startswith("SHOW COLLATION"):
            rows = [
                ["utf8_general_ci", "utf8", "33", "Yes", "Yes", "1"],
                ["utf8mb4_general_ci", "utf8mb4", "45", "Yes", "Yes", "1"],
                ["latin1_swedish_ci", "latin1", "8", "Yes", "Yes", "1"],
                ["utf8mb4_unicode_ci", "utf8mb4", "224", "", "Yes", "8"],
            ]
            cols = ["Collation", "Charset", "Id", "Default", "Compiled", "Sortlen"]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # SHOW CREATE TABLE
        if query_upper.startswith("SHOW CREATE TABLE"):
            table = query.split()[-1].strip("`; ")
            create_sql = (
                f"CREATE TABLE `{table}` (\n"
                f"  `id` int(11) NOT NULL AUTO_INCREMENT,\n"
                f"  `name` varchar(255) DEFAULT NULL,\n"
                f"  `created_at` datetime DEFAULT CURRENT_TIMESTAMP,\n"
                f"  `updated_at` datetime DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,\n"
                f"  PRIMARY KEY (`id`)\n"
                f") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
            )
            self.writer.write(
                _build_resultset(1, ["Table", "Create Table"], [[table, create_sql]])
            )
            await self.writer.drain()
            return

        # SHOW GRANTS
        if query_upper.startswith("SHOW GRANTS"):
            user = self.username or "root"
            rows = [
                [f"GRANT ALL PRIVILEGES ON *.* TO '{user}'@'%' WITH GRANT OPTION"],
            ]
            self.writer.write(_build_resultset(1, [f"Grants for {user}@%"], rows))
            await self.writer.drain()
            return

        # SHOW PROCESSLIST
        if (
            query_upper.startswith("SHOW PROCESSLIST")
            or query_upper == "SHOW FULL PROCESSLIST"
        ):
            rows = [
                [
                    str(self.connection_id),
                    self.username or "root",
                    "localhost",
                    self.database or "webapp",
                    "Query",
                    "0",
                    "init",
                    query,
                ],
                [
                    str(self.connection_id + 1),
                    "system user",
                    "",
                    None,
                    "Sleep",
                    str(random.randint(1, 1000)),
                    "",
                    None,
                ],
            ]
            cols = ["Id", "User", "Host", "db", "Command", "Time", "State", "Info"]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # SELECT queries
        if query_upper.startswith("SELECT"):
            await self._handle_select(query, query_upper, ip)
            return

        # USE database
        if query_upper.startswith("USE "):
            db = query.strip().split(None, 1)[1].strip("`; ")
            await self._handle_use_db(db, ip)
            return

        # DROP / DELETE / INSERT / UPDATE / CREATE / ALTER
        dangerous_prefixes = (
            "DROP",
            "DELETE",
            "INSERT",
            "UPDATE",
            "CREATE",
            "ALTER",
            "TRUNCATE",
        )
        if any(query_upper.startswith(kw) for kw in dangerous_prefixes):
            self.honeypot.logger.warning(f"Dangerous SQL from {ip}: {query}")
            if query_upper.startswith("INSERT"):
                self.writer.write(
                    _build_ok_packet(
                        1, affected_rows=1, last_insert_id=random.randint(1, 100)
                    )
                )
            elif query_upper.startswith("UPDATE") or query_upper.startswith("DELETE"):
                self.writer.write(
                    _build_ok_packet(1, affected_rows=random.randint(0, 5))
                )
            else:
                self.writer.write(_build_ok_packet(1))
            await self.writer.drain()
            return

        # SET commands
        if query_upper.startswith("SET "):
            self.writer.write(_build_ok_packet(1))
            await self.writer.drain()
            return

        # DESCRIBE / DESC / EXPLAIN
        if query_upper.startswith("DESC") or query_upper.startswith("EXPLAIN"):
            table = query.split()[-1].strip("`; ")
            rows = [
                ["id", "int(11)", "NO", "PRI", None, "auto_increment"],
                ["name", "varchar(255)", "YES", "", None, ""],
                ["email", "varchar(255)", "YES", "UNI", None, ""],
                ["created_at", "datetime", "YES", "", "CURRENT_TIMESTAMP", ""],
            ]
            cols = ["Field", "Type", "Null", "Key", "Default", "Extra"]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # Default: syntax error for unrecognized
        if query.strip():
            self.writer.write(
                _build_error_packet(
                    1,
                    1064,
                    f"You have an error in your SQL syntax near '{query[:30]}'",
                    "42000",
                )
            )
        else:
            self.writer.write(_build_ok_packet(1))
        await self.writer.drain()

    async def _handle_select(self, query: str, query_upper: str, ip: str):
        """Handle SELECT queries."""
        # SELECT VERSION()
        if "VERSION()" in query_upper:
            self.writer.write(
                _build_resultset(1, ["version()"], [[self._server_version.decode()]])
            )
            await self.writer.drain()
            return

        # SELECT @@version_comment
        if "@@VERSION_COMMENT" in query_upper:
            self.writer.write(
                _build_resultset(1, ["@@version_comment"], [["(Ubuntu)"]])
            )
            await self.writer.drain()
            return

        # SELECT @@version
        if "@@VERSION" in query_upper and "COMMENT" not in query_upper:
            self.writer.write(
                _build_resultset(1, ["@@version"], [[self._server_version.decode()]])
            )
            await self.writer.drain()
            return

        # SELECT DATABASE()
        if "DATABASE()" in query_upper:
            self.writer.write(
                _build_resultset(1, ["database()"], [[self.database or "webapp"]])
            )
            await self.writer.drain()
            return

        # SELECT CURRENT_USER()
        if "CURRENT_USER" in query_upper or "USER()" in query_upper:
            self.writer.write(
                _build_resultset(1, ["current_user()"], [[f"{self.username}@%"]])
            )
            await self.writer.drain()
            return

        # SELECT from information_schema.tables
        if "INFORMATION_SCHEMA.TABLES" in query_upper:
            rows = []
            for db, tables in FAKE_DB_TABLES.items():
                for t in tables:
                    rows.append(
                        [db, t, "BASE TABLE", "InnoDB", str(random.randint(10, 10000))]
                    )
            cols = ["TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE", "ENGINE", "TABLE_ROWS"]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # SELECT from information_schema.columns
        if "INFORMATION_SCHEMA.COLUMNS" in query_upper:
            rows = [
                ["webapp", "users", "id", "int(11)", "NO", "PRI"],
                ["webapp", "users", "username", "varchar(255)", "YES", ""],
                ["webapp", "users", "email", "varchar(255)", "YES", "UNI"],
                ["webapp", "users", "password", "varchar(255)", "YES", ""],
                ["webapp", "users", "role", "varchar(50)", "YES", ""],
                ["webapp", "orders", "id", "int(11)", "NO", "PRI"],
                ["webapp", "orders", "user_id", "int(11)", "YES", "MUL"],
                ["webapp", "orders", "total", "decimal(10,2)", "YES", ""],
            ]
            cols = [
                "TABLE_SCHEMA",
                "TABLE_NAME",
                "COLUMN_NAME",
                "COLUMN_TYPE",
                "IS_NULLABLE",
                "COLUMN_KEY",
            ]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # SELECT from information_schema.schemata
        if "INFORMATION_SCHEMA.SCHEMATA" in query_upper:
            rows = [[db, "utf8mb4", "utf8mb4_general_ci"] for db in FAKE_DATABASES]
            cols = [
                "SCHEMA_NAME",
                "DEFAULT_CHARACTER_SET_NAME",
                "DEFAULT_COLLATION_NAME",
            ]
            self.writer.write(_build_resultset(1, cols, rows))
            await self.writer.drain()
            return

        # SELECT * FROM users / orders etc
        if "FROM USERS" in query_upper or "FROM `USERS`" in query_upper:
            columns = ["id", "username", "email", "role", "status"]
            rows = [
                [r[k] for k in ["id", "username", "email", "role", "status"]]
                for r in FAKE_USERS_DATA
            ]
            self.writer.write(_build_resultset(1, columns, rows))
            await self.writer.drain()
            return

        if "FROM ORDERS" in query_upper or "FROM `ORDERS`" in query_upper:
            rows = [
                ["1", "1", "2024-01-15", "149.99", "completed"],
                ["2", "2", "2024-01-16", "89.50", "completed"],
                ["3", "1", "2024-02-01", "299.00", "pending"],
            ]
            self.writer.write(
                _build_resultset(1, ["id", "user_id", "date", "total", "status"], rows)
            )
            await self.writer.drain()
            return

        # Check if table doesn't exist
        import re

        table_match = re.search(r"FROM\s+`?(\w+)`?", query, re.IGNORECASE)
        if table_match:
            table_name = table_match.group(1)
            db = self.database or "webapp"
            known_tables = FAKE_DB_TABLES.get(db, [])
            if table_name.lower() not in [t.lower() for t in known_tables]:
                self.writer.write(
                    _build_error_packet(
                        1, 1146, f"Table '{db}.{table_name}' doesn't exist", "42S02"
                    )
                )
                await self.writer.drain()
                return

        # Generic SELECT: empty resultset
        self.writer.write(_build_resultset(1, ["result"], []))
        await self.writer.drain()


class MySQLHoneypot:
    """MySQL Honeypot Service"""

    def __init__(self, config: Dict[str, Any], logger, system_profile=None):
        self.config = config
        self.logger = logger
        self.port = config.get("port", 3306)
        self.bind_address = config.get("bind_address", "0.0.0.0")
        self.system_profile = system_profile

        # Server version from profile or default
        version_str = "5.7.33-0ubuntu0.18.04.1"
        if system_profile and system_profile.mysql_version:
            version_str = system_profile.mysql_version
        self.server_version = (
            version_str.encode() if isinstance(version_str, str) else version_str
        )

        self.server: Optional[asyncio.AbstractServer] = None
        self._connection_counter = 0

        # Callbacks
        self.on_connection: Optional[Callable] = None
        self.on_authentication: Optional[Callable] = None
        self.on_command: Optional[Callable] = None
        self.on_file_download: Optional[Callable] = None
        self.on_session_end: Optional[Callable] = None

        self.sessions: Dict[str, Any] = {}

    async def start(self):
        self.logger.info(f"Starting MySQL honeypot on {self.bind_address}:{self.port}")
        self.server = await asyncio.start_server(
            self._client_connected, self.bind_address, self.port
        )
        self.logger.info(f"MySQL honeypot listening on port {self.port}")

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.logger.info("MySQL honeypot stopped")

    async def _client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        self._connection_counter += 1
        handler = MySQLClientHandler(self, reader, writer, self._connection_counter)
        await handler.handle()


if __name__ == "__main__":
    import logging

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("MySQLHoneypot")

    config = {"port": 3307, "bind_address": "0.0.0.0"}
    honeypot = MySQLHoneypot(config, logger)

    async def test():
        await honeypot.start()
        print("\n[*] MySQL Honeypot running on port 3307")
        print("[*] Try: mysql -h 127.0.0.1 -P 3307 -u root -p")
        print("[*] Press Ctrl+C to stop\n")
        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            await honeypot.stop()

    asyncio.run(test())
