"""
SSH Honeypot
Emulates SSH service with realistic filesystem, 30+ commands,
shell processing (pipes, redirects, chaining), and anti-fingerprinting.
"""

import asyncio
import asyncssh
from asyncssh import SSHServer, SSHServerSession, SSHServerChannel
from typing import Optional, Callable, Dict, Any, List
from datetime import datetime, timezone
import functools
import os
import random
import time

from core.system_profile import SystemProfile
from honeypots import download
from honeypots.fake_filesystem import RealisticFilesystem


# Fallback credential set used only when the honeypot config does not supply
# its own `credentials` list. Keep the real list in config/honeypot_config.json.
DEFAULT_CREDENTIALS = [
    ("root", "root"),
    ("root", "toor"),
    ("root", "123456"),
    ("admin", "admin"),
    ("admin", "password"),
    ("ubuntu", "ubuntu"),
    ("test", "test"),
]

# Longest line the shell keeps, like a terminal in canonical mode.
MAX_INPUT_LINE = 4096


class HoneypotSSHServerSession(SSHServerSession):
    """SSH server session handler with realistic shell emulation."""

    def __init__(
        self, session_callback, filesystem, system_profile=None, username="root"
    ):
        self.session_callback = session_callback
        self.session_data = {"commands": [], "username": username, "password": None}
        self.filesystem = filesystem
        self.profile = system_profile
        self._username = username
        self._hostname = system_profile.hostname if system_profile else "server"
        self._env = {
            "HOME": "/root",
            "USER": username,
            "LOGNAME": username,
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PWD": "/root",
            "TERM": "xterm-256color",
            "LANG": "en_US.UTF-8",
            "HOSTNAME": self._hostname,
        }
        self._input_buffer = ""
        self._interactive = True

    def connection_made(self, chan: SSHServerChannel):
        self._chan = chan

    def shell_requested(self) -> bool:
        # Send prompt after shell is established
        asyncio.get_event_loop().call_soon(self._send_prompt)
        return True

    def exec_requested(self, command: str) -> bool:
        self._interactive = False
        asyncio.ensure_future(self._process_command_async(command))
        return True

    def subsystem_requested(self, subsystem: str) -> bool:
        return subsystem == "sftp"

    def data_received(self, data, datatype):
        """Handle interactive input."""
        if not self._interactive:
            return  # stdin of an exec request: no shell is reading it
        for ch in data:
            if ch == "\r" or ch == "\n":
                if self._input_buffer.strip():
                    asyncio.ensure_future(
                        self._process_command_async(self._input_buffer.strip())
                    )
                else:
                    self._send_prompt()
                self._input_buffer = ""
            elif ch == "\x7f" or ch == "\x08":  # Backspace
                if self._input_buffer:
                    self._input_buffer = self._input_buffer[:-1]
                    self._chan.write("\x08 \x08")
            elif ch == "\x03":  # Ctrl+C
                self._input_buffer = ""
                self._chan.write("^C\n")
                self._send_prompt()
            elif ch == "\x04":  # Ctrl+D
                if not self._input_buffer:
                    self._chan.write("logout\n")
                    self._chan.close()
            elif len(self._input_buffer) < MAX_INPUT_LINE:
                self._input_buffer += ch
                self._chan.write(ch)

    def _send_prompt(self):
        if self._chan.is_closing():
            return
        cwd = self.filesystem.cwd
        if cwd == "/root":
            cwd_display = "~"
        elif cwd.startswith("/root/"):
            cwd_display = "~/" + cwd[6:]
        else:
            cwd_display = cwd
        prompt_char = "#" if self._username == "root" else "$"
        self._chan.write(
            f"{self._username}@{self._hostname}:{cwd_display}{prompt_char} "
        )

    async def _process_command_async(self, command: str):
        """Process a command with realistic timing."""
        if self._interactive:
            self._chan.write("\n")

        # Log the command
        self.session_data["commands"].append(
            {"command": command, "timestamp": datetime.now(timezone.utc).isoformat()}
        )

        if self.session_callback:
            asyncio.create_task(self.session_callback("command", command))

        # Add to bash_history
        self.filesystem.add_history(command)

        # Process shell syntax (chaining with ;, &&, ||)
        output = await self._execute_shell_line(command)

        if output and not self._chan.is_closing():
            # Realistic timing
            await asyncio.sleep(random.uniform(0.01, 0.05))
            self._chan.write(output)
            if not output.endswith("\n"):
                self._chan.write("\n")

        self._env["PWD"] = self.filesystem.cwd
        if self._interactive:
            self._send_prompt()
        elif not self._chan.is_closing():
            self._chan.exit(0)

    async def _execute_shell_line(self, line: str) -> str:
        """Execute a shell line handling ;, &&, ||."""
        # Split on ; first (unconditional chaining)
        segments = self._split_chain(line)
        all_output = []

        for seg_type, seg_cmd in segments:
            seg_cmd = seg_cmd.strip()
            if not seg_cmd:
                continue

            output = self._execute_single_command(seg_cmd)
            success = not output.startswith(
                ("bash:", "cat:", "cd:", "ls:", "rm:", "mkdir:", "chmod:")
            )

            if seg_type == "&&" and not success:
                all_output.append(output)
                break
            elif seg_type == "||" and success:
                all_output.append(output)
                break
            else:
                if output:
                    all_output.append(output)

        return "\n".join(all_output)

    def _split_chain(self, line: str) -> List[tuple]:
        """Split command by ;, &&, ||."""
        results = []
        current = ""
        chain_type = ";"  # first command always runs
        i = 0
        in_quotes = None

        while i < len(line):
            ch = line[i]
            if ch in ('"', "'") and in_quotes is None:
                in_quotes = ch
                current += ch
            elif ch == in_quotes:
                in_quotes = None
                current += ch
            elif in_quotes:
                current += ch
            elif ch == ";":
                results.append((chain_type, current))
                current = ""
                chain_type = ";"
            elif ch == "&" and i + 1 < len(line) and line[i + 1] == "&":
                results.append((chain_type, current))
                current = ""
                chain_type = "&&"
                i += 1
            elif ch == "|" and i + 1 < len(line) and line[i + 1] == "|":
                results.append((chain_type, current))
                current = ""
                chain_type = "||"
                i += 1
            else:
                current += ch
            i += 1

        if current.strip():
            results.append((chain_type, current))
        return results

    def _execute_single_command(self, command: str) -> str:
        """Execute a single command (may contain pipes and redirects)."""
        # Handle env variable substitution
        command = self._substitute_env(command)

        # Handle pipes
        if "|" in command and "||" not in command:
            parts = command.split("|")
            output = ""
            for part in parts:
                part = part.strip()
                if not part:
                    continue
                if output:
                    # pipe output as "input" — we just filter through grep/head/tail/wc/sort
                    output = self._pipe_filter(part, output)
                else:
                    output = self._execute_base_command(part)
            return output

        # Handle redirects
        redirect_file = None
        append_mode = False
        if ">>" in command:
            parts = command.split(">>", 1)
            command = parts[0].strip()
            redirect_file = parts[1].strip()
            append_mode = True
        elif ">" in command:
            parts = command.split(">", 1)
            command = parts[0].strip()
            redirect_file = parts[1].strip()

        output = self._execute_base_command(command)

        if redirect_file:
            if append_mode:
                self.filesystem.append_file(redirect_file, output + "\n")
            else:
                self.filesystem.write_file(redirect_file, output + "\n")
            return ""

        return output

    def _substitute_env(self, command: str) -> str:
        """Substitute $VAR and ${VAR} in command."""
        for var, val in self._env.items():
            command = command.replace(f"${{{var}}}", val)
            command = command.replace(f"${var}", val)
        # Backtick substitution (simple case)
        if "`" in command:
            import re

            def _backtick_replace(m):
                inner = m.group(1)
                return self._execute_base_command(inner)

            command = re.sub(r"`([^`]+)`", _backtick_replace, command)
        # $() substitution
        if "$(" in command:
            import re

            def _dollar_paren_replace(m):
                inner = m.group(1)
                return self._execute_base_command(inner)

            command = re.sub(r"\$\(([^)]+)\)", _dollar_paren_replace, command)
        return command

    def _pipe_filter(self, filter_cmd: str, input_text: str) -> str:
        """Apply a pipe filter command to input text."""
        parts = filter_cmd.strip().split()
        if not parts:
            return input_text
        cmd = parts[0]
        args = parts[1:]
        lines = input_text.split("\n")

        if cmd == "grep":
            pattern = args[-1] if args else ""
            flags = args[:-1] if len(args) > 1 else []
            invert = "-v" in flags
            ignore_case = "-i" in flags
            result = []
            for line in lines:
                target = line.lower() if ignore_case else line
                pat = pattern.lower() if ignore_case else pattern
                match = pat in target
                if match != invert:
                    result.append(line)
            return "\n".join(result)
        elif cmd == "head":
            n = 10
            if args and args[0].startswith("-"):
                try:
                    n = int(args[0][1:])
                except ValueError:
                    if len(args) > 1:
                        try:
                            n = int(args[1])
                        except:
                            pass
            return "\n".join(lines[:n])
        elif cmd == "tail":
            n = 10
            if args and args[0].startswith("-"):
                try:
                    n = int(args[0][1:])
                except ValueError:
                    if len(args) > 1:
                        try:
                            n = int(args[1])
                        except:
                            pass
            return "\n".join(lines[-n:])
        elif cmd == "wc":
            if "-l" in args:
                return str(len([l for l in lines if l]))
            elif "-w" in args:
                return str(sum(len(l.split()) for l in lines))
            elif "-c" in args:
                return str(len(input_text))
            else:
                line_count = len([l for l in lines if l])
                word_count = sum(len(l.split()) for l in lines)
                return f"  {line_count}  {word_count}  {len(input_text)}"
        elif cmd == "sort":
            sorted_lines = sorted(lines)
            if "-r" in args:
                sorted_lines.reverse()
            if "-u" in args:
                seen = set()
                unique = []
                for l in sorted_lines:
                    if l not in seen:
                        seen.add(l)
                        unique.append(l)
                sorted_lines = unique
            return "\n".join(sorted_lines)
        elif cmd == "uniq":
            result = []
            prev = None
            for l in lines:
                if l != prev:
                    result.append(l)
                    prev = l
            return "\n".join(result)
        elif cmd == "awk":
            # Very basic: awk '{print $N}'
            if len(args) >= 1 and "print" in args[0]:
                import re

                m = re.search(r"\$(\d+)", args[0])
                if m:
                    idx = int(m.group(1))
                    result = []
                    for l in lines:
                        fields = l.split()
                        if idx <= len(fields):
                            result.append(fields[idx - 1] if idx > 0 else l)
                    return "\n".join(result)
            return input_text
        elif cmd == "cut":
            return input_text
        elif cmd == "tee":
            if args:
                self.filesystem.write_file(args[0], input_text + "\n")
            return input_text
        else:
            return input_text

    def _execute_base_command(self, command: str) -> str:
        """Execute a single base command without pipes or redirects."""
        parts = command.strip().split()
        if not parts:
            return ""

        cmd = parts[0]
        args = parts[1:]

        # Remove common flags for simplicity
        flag_args = [a for a in args if a.startswith("-")]
        pos_args = [a for a in args if not a.startswith("-")]

        handlers = {
            "ls": self._cmd_ls,
            "pwd": self._cmd_pwd,
            "cd": self._cmd_cd,
            "cat": self._cmd_cat,
            "whoami": self._cmd_whoami,
            "uname": self._cmd_uname,
            "id": self._cmd_id,
            "ifconfig": self._cmd_ifconfig,
            "ip": self._cmd_ip,
            "wget": self._cmd_wget,
            "curl": self._cmd_curl,
            "ps": self._cmd_ps,
            "netstat": self._cmd_netstat,
            "ss": self._cmd_netstat,
            "df": self._cmd_df,
            "free": self._cmd_free,
            "uptime": self._cmd_uptime,
            "top": self._cmd_top,
            "w": self._cmd_w,
            "who": self._cmd_who,
            "history": self._cmd_history,
            "echo": self._cmd_echo,
            "grep": self._cmd_grep,
            "find": self._cmd_find,
            "chmod": self._cmd_chmod,
            "mkdir": self._cmd_mkdir,
            "touch": self._cmd_touch,
            "rm": self._cmd_rm,
            "head": self._cmd_head,
            "tail": self._cmd_tail,
            "wc": self._cmd_wc,
            "sort": self._cmd_sort,
            "hostname": self._cmd_hostname,
            "date": self._cmd_date,
            "env": self._cmd_env,
            "export": self._cmd_export,
            "unset": self._cmd_unset,
            "which": self._cmd_which,
            "type": self._cmd_type,
            "file": self._cmd_file,
            "mount": self._cmd_mount,
            "last": self._cmd_last,
            "service": self._cmd_service,
            "systemctl": self._cmd_systemctl,
            "cp": self._cmd_cp,
            "mv": self._cmd_mv,
            "exit": self._cmd_exit,
            "logout": self._cmd_exit,
        }

        handler = handlers.get(cmd)
        if handler:
            return handler(args, flag_args, pos_args)

        # Check if it's in the filesystem bin
        if self.filesystem.file_exists(
            f"/usr/bin/{cmd}"
        ) or self.filesystem.file_exists(f"/usr/sbin/{cmd}"):
            return ""  # Pretend it ran successfully with no output

        return f"bash: {cmd}: command not found"

    # --- Command implementations ---

    def _cmd_ls(self, args, flags, pos_args) -> str:
        path = pos_args[0] if pos_args else None
        show_all = "-a" in flags or "-la" in flags or "-al" in flags
        long_fmt = "-l" in flags or "-la" in flags or "-al" in flags or "-lh" in flags

        if long_fmt or show_all:
            return self.filesystem.list_dir_long(path, show_all=True)
        files = self.filesystem.list_dir(path or self.filesystem.cwd)
        if not files and path:
            normalized = self.filesystem._normalize_path(path)
            if not self.filesystem.file_exists(normalized):
                return f"ls: cannot access '{path}': No such file or directory"
        return "  ".join(f for f in files if show_all or not f.startswith("."))

    def _cmd_pwd(self, args, flags, pos_args) -> str:
        return self.filesystem.cwd

    def _cmd_cd(self, args, flags, pos_args) -> str:
        target = pos_args[0] if pos_args else "~"
        success, msg = self.filesystem.change_dir(target)
        self._env["PWD"] = self.filesystem.cwd
        return "" if success else msg

    def _cmd_cat(self, args, flags, pos_args) -> str:
        if not pos_args:
            return "cat: missing file operand"
        outputs = []
        for f in pos_args:
            outputs.append(self.filesystem.read_file(f))
        return "\n".join(outputs)

    def _cmd_whoami(self, args, flags, pos_args) -> str:
        return self._username

    def _cmd_uname(self, args, flags, pos_args) -> str:
        if "-a" in flags:
            if self.profile:
                return self.profile.get_uname_a()
            return f"Linux {self._hostname} 5.15.0-56-generic #62-Ubuntu SMP Tue Nov 22 19:54:14 UTC 2022 x86_64 GNU/Linux"
        if "-r" in flags:
            return self.profile.kernel_version if self.profile else "5.15.0-56-generic"
        if "-n" in flags:
            return self._hostname
        if "-s" in flags or not flags:
            return "Linux"
        return "Linux"

    def _cmd_id(self, args, flags, pos_args) -> str:
        if self._username == "root":
            return "uid=0(root) gid=0(root) groups=0(root)"
        return f"uid=1000({self._username}) gid=1000({self._username}) groups=1000({self._username}),27(sudo)"

    def _cmd_ifconfig(self, args, flags, pos_args) -> str:
        return (
            f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            f"        inet {self._env.get('HOSTNAME_IP', self.profile.ip_address if self.profile else '192.168.1.100')}"
            f"  netmask 255.255.255.0  broadcast {self.profile.ip_address.rsplit('.', 1)[0] + '.255' if self.profile else '192.168.1.255'}\n"
            f"        inet6 fe80::a00:27ff:fe12:3456  prefixlen 64  scopeid 0x20<link>\n"
            f"        ether {self.profile.mac_address if self.profile else '52:54:00:12:34:56'}  txqueuelen 1000  (Ethernet)\n"
            f"        RX packets 153842  bytes 162538942 (162.5 MB)\n"
            f"        TX packets 89234  bytes 12453821 (12.4 MB)\n"
            f"\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            f"        inet 127.0.0.1  netmask 255.0.0.0\n"
            f"        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
            f"        loop  txqueuelen 1000  (Local Loopback)\n"
        )

    def _cmd_ip(self, args, flags, pos_args) -> str:
        if pos_args and pos_args[0] in ("addr", "a"):
            ip = self.profile.ip_address if self.profile else "192.168.1.100"
            mac = self.profile.mac_address if self.profile else "52:54:00:12:34:56"
            return (
                f"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                f"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                f"    inet 127.0.0.1/8 scope host lo\n"
                f"       valid_lft forever preferred_lft forever\n"
                f"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                f"    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {ip}/24 brd {ip.rsplit('.', 1)[0]}.255 scope global eth0\n"
                f"       valid_lft forever preferred_lft forever\n"
            )
        return self._cmd_ifconfig(args, flags, pos_args)

    @staticmethod
    def _url_host(url: str) -> str:
        """Extract the host portion of a URL without resolving it."""
        rest = url.split("://", 1)[-1]
        return rest.split("/", 1)[0].split(":", 1)[0] or "unknown"

    @staticmethod
    def _fake_resolved_ip(host: str) -> str:
        """Deterministic plausible public IP for a host, so repeated lookups of
        the same host stay consistent within and across sessions."""
        h = abs(hash(host))
        return f"{93}.{184 + h % 40}.{h // 7 % 254 + 1}.{h % 254 + 1}"

    def _cmd_wget(self, args, flags, pos_args) -> str:
        url = pos_args[-1] if pos_args else ""
        if not url:
            return "wget: missing URL"
        asyncio.create_task(self.session_callback("download_attempt", url))
        host = self._url_host(url)
        ip = self._fake_resolved_ip(host)
        fname = url.rstrip("/").split("/")[-1] or "index.html"
        size = random.randint(1024, 5_000_000)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        human = (
            f"{size / 1024:.1f}K" if size < 1_048_576 else f"{size / 1_048_576:.1f}M"
        )
        bar = "=" * 38 + ">"
        return (
            f"--{now}--  {url}\n"
            f"Resolving {host} ({host})... {ip}\n"
            f"Connecting to {host} ({host})|{ip}|:80... connected.\n"
            f"HTTP request sent, awaiting response... 200 OK\n"
            f"Length: {size} ({human}) [application/octet-stream]\n"
            f"Saving to: '{fname}'\n\n"
            f"{fname}          100%[{bar}] {human}  --.-KB/s    in 0.04s  \n\n"
            f"{now} ({size / 51200:.1f} KB/s) - '{fname}' saved [{size}/{size}]"
        )

    def _cmd_curl(self, args, flags, pos_args) -> str:
        url = pos_args[-1] if pos_args else ""
        if not url:
            return "curl: try 'curl --help' for more information"
        asyncio.create_task(self.session_callback("download_attempt", url))
        # Plain `curl URL` writes the body to stdout; with -o/-O it is silent on
        # success. Either way, mimicking a clean fetch avoids the resolve-failure
        # tell that flagged this as a honeypot.
        if "O" in flags or "o" in flags or "-remote-name" in args:
            return ""
        return ""

    def _cmd_ps(self, args, flags, pos_args) -> str:
        processes = [
            (
                "1",
                "root",
                "0.0",
                "0.5",
                "169932",
                "11248",
                "?",
                "Ss",
                "Jan01",
                "0:12",
                "/sbin/init",
            ),
            (
                "2",
                "root",
                "0.0",
                "0.0",
                "0",
                "0",
                "?",
                "S",
                "Jan01",
                "0:00",
                "[kthreadd]",
            ),
        ]
        # Add realistic services
        services = [
            ("/usr/sbin/sshd -D", "Ss", "root"),
            ("/usr/sbin/cron -f", "Ss", "root"),
            ("/usr/bin/python3 /usr/bin/networkd-dispatcher", "Ss", "root"),
            ("/lib/systemd/systemd-journald", "Ss", "root"),
            ("/lib/systemd/systemd-udevd", "Ss", "root"),
            ("/lib/systemd/systemd-logind", "Ss", "root"),
            ("/lib/systemd/systemd-resolved", "Ss", "systemd+"),
            ("/usr/sbin/atd -f", "Ss", "daemon"),
            ("sshd: root@pts/0", "Ss", "root"),
            ("-bash", "Ss", "root"),
        ]
        if self.profile and self.profile.server_personality == "nginx":
            services.append(
                ("nginx: master process /usr/sbin/nginx -g daemon on;", "Ss", "root")
            )
            services.append(("nginx: worker process", "S", "www-data"))
        else:
            services.append(("/usr/sbin/apache2 -k start", "Ss", "root"))
            services.append(("/usr/sbin/apache2 -k start", "S", "www-data"))

        services.append(("/usr/sbin/mysqld", "Sl", "mysql"))

        for i, (cmd_str, stat, user) in enumerate(services):
            pid = random.randint(100, 9000)
            mem = random.uniform(0.1, 2.0)
            vsz = random.randint(10000, 500000)
            rss = random.randint(1000, 50000)
            processes.append(
                (
                    str(pid),
                    user,
                    f"{random.uniform(0, 1.0):.1f}",
                    f"{mem:.1f}",
                    str(vsz),
                    str(rss),
                    "?",
                    stat,
                    "Jan01",
                    f"{random.randint(0, 5)}:{random.randint(0, 59):02d}",
                    cmd_str,
                )
            )

        if "aux" in " ".join(args):
            header = f"{'USER':<10}{'PID':>6} {'%CPU':>5} {'%MEM':>5} {'VSZ':>7} {'RSS':>6} {'TTY':<5} {'STAT':<4} {'START':<6} {'TIME':<6} COMMAND"
            lines = [header]
            for p in processes:
                lines.append(
                    f"{p[1]:<10}{p[0]:>6} {p[2]:>5} {p[3]:>5} {p[4]:>7} {p[5]:>6} {p[6]:<5} {p[7]:<4} {p[8]:<6} {p[9]:<6} {p[10]}"
                )
            return "\n".join(lines)

        return (
            "  PID TTY          TIME CMD\n"
            "    1 ?        00:00:12 systemd\n"
            f"  {random.randint(100, 999)} ?        00:00:00 sshd\n"
            f"  {random.randint(1000, 9999)} pts/0    00:00:00 bash\n"
            f"  {random.randint(10000, 30000)} pts/0    00:00:00 ps"
        )

    def _cmd_netstat(self, args, flags, pos_args) -> str:
        ssh_port = self.profile.ssh_port if self.profile else 22
        http_port = self.profile.http_port if self.profile else 80
        mysql_port = self.profile.mysql_port if self.profile else 3306
        lines = [
            "Active Internet connections (only servers)",
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
            f"tcp        0      0 0.0.0.0:{ssh_port}              0.0.0.0:*               LISTEN      {random.randint(100,999)}/sshd",
            f"tcp        0      0 0.0.0.0:{http_port}              0.0.0.0:*               LISTEN      {random.randint(100,999)}/nginx",
            f"tcp        0      0 127.0.0.1:{mysql_port}           0.0.0.0:*               LISTEN      {random.randint(100,999)}/mysqld",
            f"tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN      {random.randint(100,999)}/systemd-resolve",
            f"tcp6       0      0 :::{ssh_port}                  :::*                    LISTEN      {random.randint(100,999)}/sshd",
        ]
        return "\n".join(lines)

    def _cmd_df(self, args, flags, pos_args) -> str:
        if "-h" in flags:
            total = random.randint(20, 100)
            used = int(total * random.uniform(0.3, 0.7))
            avail = total - used
            pct = int(used / total * 100)
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                f"/dev/sda1        {total}G   {used}G   {avail}G  {pct}% /\n"
                "tmpfs           2.0G     0  2.0G   0% /dev/shm\n"
                "tmpfs           394M  1.1M  393M   1% /run\n"
                "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
                "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n"
            )
        return "Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/sda1       41284928 12845312  26317600  33% /"

    def _cmd_free(self, args, flags, pos_args) -> str:
        mem_mb = self.profile.memory_mb if self.profile else 4096
        used = int(mem_mb * random.uniform(0.3, 0.7))
        buffers = int(mem_mb * random.uniform(0.05, 0.15))
        cached = int(mem_mb * random.uniform(0.1, 0.25))
        free = mem_mb - used
        avail = free + cached
        swap = mem_mb // 2
        return (
            "               total        used        free      shared  buff/cache   available\n"
            f"Mem:        {mem_mb:>8}    {used:>8}    {free:>8}    {random.randint(10, 200):>8}    {buffers + cached:>8}    {avail:>8}\n"
            f"Swap:       {swap:>8}           0    {swap:>8}\n"
        )

    def _cmd_uptime(self, args, flags, pos_args) -> str:
        if self.profile:
            secs = self.profile.get_uptime_seconds()
            days = int(secs / 86400)
            hours = int((secs % 86400) / 3600)
            mins = int((secs % 3600) / 60)
            uptime_str = f"{days} days, {hours:2d}:{mins:02d}"
        else:
            uptime_str = "42 days, 12:34"
        now = datetime.now(timezone.utc).strftime("%H:%M:%S")
        users = random.randint(1, 3)
        l1 = random.uniform(0.01, 1.5)
        l5 = random.uniform(0.01, 1.2)
        l15 = random.uniform(0.01, 1.0)
        return f" {now} up {uptime_str},  {users} user{'s' if users > 1 else ''},  load average: {l1:.2f}, {l5:.2f}, {l15:.2f}"

    def _cmd_top(self, args, flags, pos_args) -> str:
        # Return a single snapshot
        return (
            f"top - {datetime.now(timezone.utc).strftime('%H:%M:%S')} up {random.randint(1, 180)} days, "
            f"{random.randint(0, 23)}:{random.randint(0, 59):02d},  1 user,  load average: "
            f"{random.uniform(0.01, 1.5):.2f}, {random.uniform(0.01, 1.2):.2f}, {random.uniform(0.01, 1.0):.2f}\n"
            f"Tasks: {random.randint(80, 150)} total,   1 running, {random.randint(80, 150)} sleeping,   0 stopped,   0 zombie\n"
            f"%Cpu(s):  {random.uniform(1, 15):.1f} us,  {random.uniform(0.5, 5):.1f} sy,  0.0 ni, "
            f"{random.uniform(80, 97):.1f} id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
            f"MiB Mem :   {self.profile.memory_mb if self.profile else 4096:.1f} total,   "
            f"{random.uniform(500, 2000):.1f} free,   {random.uniform(500, 2000):.1f} used,   "
            f"{random.uniform(200, 1000):.1f} buff/cache"
        )

    def _cmd_w(self, args, flags, pos_args) -> str:
        now = datetime.now(timezone.utc).strftime("%H:%M:%S")
        return (
            f" {now} up {random.randint(1, 180)} days, {random.randint(0, 23)}:{random.randint(0, 59):02d}, "
            f"1 user, load average: {random.uniform(0, 1.5):.2f}, {random.uniform(0, 1):.2f}, {random.uniform(0, 0.8):.2f}\n"
            f"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"root     pts/0    {random.randint(10, 192)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
            f"      {now}    0.00s  0.01s  0.00s w"
        )

    def _cmd_who(self, args, flags, pos_args) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        return f"root     pts/0        {now} ({random.randint(10, 192)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)})"

    def _cmd_history(self, args, flags, pos_args) -> str:
        content = self.filesystem.read_file("/root/.bash_history")
        lines = content.strip().split("\n")
        return "\n".join(f"  {i+1}  {line}" for i, line in enumerate(lines))

    def _cmd_echo(self, args, flags, pos_args) -> str:
        text = " ".join(args)
        # Remove surrounding quotes
        if len(text) >= 2 and text[0] in ('"', "'") and text[-1] == text[0]:
            text = text[1:-1]
        return text

    def _cmd_grep(self, args, flags, pos_args) -> str:
        if len(pos_args) < 2:
            return "Usage: grep [OPTION]... PATTERN [FILE]..."
        pattern = pos_args[0]
        filename = pos_args[1]
        content = self.filesystem.read_file(filename)
        if content.startswith("cat:"):
            return f"grep: {filename}: No such file or directory"
        results = []
        ignore_case = "-i" in flags
        for line in content.split("\n"):
            target = line.lower() if ignore_case else line
            pat = pattern.lower() if ignore_case else pattern
            if pat in target:
                results.append(line)
        return "\n".join(results)

    def _cmd_find(self, args, flags, pos_args) -> str:
        search_path = pos_args[0] if pos_args else "."
        name_pattern = None
        for i, a in enumerate(args):
            if a == "-name" and i + 1 < len(args):
                name_pattern = args[i + 1]
        if not name_pattern:
            # Just list directories
            return search_path
        results = self.filesystem.glob(os.path.join(search_path, name_pattern))
        return "\n".join(results) if results else ""

    def _cmd_chmod(self, args, flags, pos_args) -> str:
        if len(pos_args) < 2:
            return "chmod: missing operand"
        mode = pos_args[0]
        filepath = pos_args[1]
        success, msg = self.filesystem.chmod(filepath, mode)
        return "" if success else msg

    def _cmd_mkdir(self, args, flags, pos_args) -> str:
        if not pos_args:
            return "mkdir: missing operand"
        outputs = []
        for d in pos_args:
            if "-p" in flags:
                # Create parent dirs
                parts = d.split("/")
                current = ""
                for part in parts:
                    if not part:
                        current = "/"
                        continue
                    current = os.path.join(current, part) if current else "/" + part
                    self.filesystem.make_dir(current)
            else:
                success, msg = self.filesystem.make_dir(d)
                if not success:
                    outputs.append(msg)
        return "\n".join(outputs)

    def _cmd_touch(self, args, flags, pos_args) -> str:
        for f in pos_args:
            self.filesystem.touch_file(f)
        return ""

    def _cmd_rm(self, args, flags, pos_args) -> str:
        outputs = []
        for f in pos_args:
            success, msg = self.filesystem.remove_file(f)
            if not success:
                outputs.append(msg)
        return "\n".join(outputs)

    def _cmd_head(self, args, flags, pos_args) -> str:
        if not pos_args:
            return ""
        n = 10
        for f in flags:
            if f.startswith("-n"):
                try:
                    n = int(f[2:])
                except:
                    pass
            elif f[1:].isdigit():
                n = int(f[1:])
        content = self.filesystem.read_file(pos_args[0])
        if content.startswith("cat:"):
            return content.replace("cat:", "head:")
        lines = content.split("\n")
        return "\n".join(lines[:n])

    def _cmd_tail(self, args, flags, pos_args) -> str:
        if not pos_args:
            return ""
        n = 10
        for f in flags:
            if f.startswith("-n"):
                try:
                    n = int(f[2:])
                except:
                    pass
            elif f[1:].isdigit():
                n = int(f[1:])
        content = self.filesystem.read_file(pos_args[0])
        if content.startswith("cat:"):
            return content.replace("cat:", "tail:")
        lines = content.split("\n")
        return "\n".join(lines[-n:])

    def _cmd_wc(self, args, flags, pos_args) -> str:
        if not pos_args:
            return ""
        content = self.filesystem.read_file(pos_args[0])
        if content.startswith("cat:"):
            return f"wc: {pos_args[0]}: No such file or directory"
        lines = content.split("\n")
        words = sum(len(l.split()) for l in lines)
        chars = len(content)
        if "-l" in flags:
            return f"{len(lines)} {pos_args[0]}"
        return f"  {len(lines)}  {words}  {chars} {pos_args[0]}"

    def _cmd_sort(self, args, flags, pos_args) -> str:
        if not pos_args:
            return ""
        content = self.filesystem.read_file(pos_args[0])
        if content.startswith("cat:"):
            return content.replace("cat:", "sort:")
        lines = sorted(content.split("\n"))
        if "-r" in flags:
            lines.reverse()
        return "\n".join(lines)

    def _cmd_hostname(self, args, flags, pos_args) -> str:
        return self._hostname

    def _cmd_date(self, args, flags, pos_args) -> str:
        return datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")

    def _cmd_env(self, args, flags, pos_args) -> str:
        return "\n".join(f"{k}={v}" for k, v in sorted(self._env.items()))

    def _cmd_export(self, args, flags, pos_args) -> str:
        for a in args:
            if "=" in a:
                key, val = a.split("=", 1)
                self._env[key] = val
        return ""

    def _cmd_unset(self, args, flags, pos_args) -> str:
        for a in pos_args:
            self._env.pop(a, None)
        return ""

    def _cmd_which(self, args, flags, pos_args) -> str:
        results = []
        for cmd in pos_args:
            if self.filesystem.file_exists(f"/usr/bin/{cmd}"):
                results.append(f"/usr/bin/{cmd}")
            elif self.filesystem.file_exists(f"/usr/sbin/{cmd}"):
                results.append(f"/usr/sbin/{cmd}")
            else:
                results.append(f"{cmd} not found")
        return "\n".join(results)

    def _cmd_type(self, args, flags, pos_args) -> str:
        results = []
        for cmd in pos_args:
            if self.filesystem.file_exists(f"/usr/bin/{cmd}"):
                results.append(f"{cmd} is /usr/bin/{cmd}")
            else:
                results.append(f"bash: type: {cmd}: not found")
        return "\n".join(results)

    def _cmd_file(self, args, flags, pos_args) -> str:
        if not pos_args:
            return "Usage: file [FILE...]"
        results = []
        for f in pos_args:
            if self.filesystem.is_directory(self.filesystem._normalize_path(f)):
                results.append(f"{f}: directory")
            elif self.filesystem.file_exists(f):
                results.append(f"{f}: ASCII text")
            else:
                results.append(f"{f}: cannot open (No such file or directory)")
        return "\n".join(results)

    def _cmd_mount(self, args, flags, pos_args) -> str:
        return (
            "/dev/sda1 on / type ext4 (rw,relatime,errors=remount-ro)\n"
            "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
            "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\n"
            "tmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=805364k,mode=755)\n"
            "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev)\n"
        )

    def _cmd_last(self, args, flags, pos_args) -> str:
        lines = []
        import datetime as dt

        for i in range(5):
            t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(
                hours=random.randint(1, 720)
            )
            ip = f"{random.randint(10, 192)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
            lines.append(
                f"root     pts/{i}        {ip:<16}{t.strftime('%a %b %d %H:%M')}   still logged in"
            )
        lines.append(
            f"\nwtmp begins {(dt.datetime.now(timezone.utc) - dt.timedelta(days=90)).strftime('%a %b %d %H:%M:%S %Y')}"
        )
        return "\n".join(lines)

    def _cmd_service(self, args, flags, pos_args) -> str:
        if len(pos_args) >= 2:
            service_name = pos_args[0]
            action = pos_args[1]
            if action == "status":
                return f" * {service_name} is running"
            return ""
        return "Usage: service <service> <action>"

    def _cmd_systemctl(self, args, flags, pos_args) -> str:
        if len(pos_args) >= 2:
            action = pos_args[0]
            service = pos_args[1]
            if action == "status":
                return (
                    f"● {service}.service - {service.capitalize()} Service\n"
                    f"     Loaded: loaded (/lib/systemd/system/{service}.service; enabled; vendor preset: enabled)\n"
                    f"     Active: active (running) since Mon 2024-01-15 08:00:00 UTC; {random.randint(1, 90)} days ago\n"
                    f"   Main PID: {random.randint(100, 9999)} ({service})\n"
                    f"      Tasks: {random.randint(1, 20)} (limit: 4915)\n"
                    f"     Memory: {random.uniform(10, 200):.1f}M\n"
                    f"        CPU: {random.uniform(1, 300):.3f}s\n"
                )
            return ""
        return ""

    def _cmd_cp(self, args, flags, pos_args) -> str:
        if len(pos_args) < 2:
            return "cp: missing file operand"
        src = pos_args[0]
        dst = pos_args[1]
        content = self.filesystem.read_file(src)
        if content.startswith("cat:"):
            return f"cp: cannot stat '{src}': No such file or directory"
        self.filesystem.write_file(dst, content)
        return ""

    def _cmd_mv(self, args, flags, pos_args) -> str:
        if len(pos_args) < 2:
            return "mv: missing file operand"
        src = pos_args[0]
        dst = pos_args[1]
        content = self.filesystem.read_file(src)
        if content.startswith("cat:"):
            return f"mv: cannot stat '{src}': No such file or directory"
        self.filesystem.write_file(dst, content)
        self.filesystem.remove_file(src)
        return ""

    def _cmd_exit(self, args, flags, pos_args) -> str:
        if self._interactive:
            self._chan.write("logout\n")
        self._chan.exit(0)
        return ""

    def pty_requested(self, term_type: str, term_size: tuple, term_modes: dict) -> bool:
        return True

    def window_change_requested(
        self, width: int, height: int, pixwidth: int, pixheight: int
    ):
        pass


class HoneypotSSHServer(SSHServer):
    """SSH server implementation."""

    def __init__(self, honeypot):
        self.honeypot = honeypot
        self._conn = None
        self._session_id = None

    def connection_made(self, conn):
        self._conn = conn
        peername = conn.get_extra_info("peername")
        if peername:
            # The session exists before anything is awaited, so even the first
            # login attempt has somewhere to be recorded.
            session = self.honeypot._open_session(peername[0], peername[1])
            self._session_id = session.session_id
            asyncio.create_task(self.honeypot._announce(session, conn))

    def connection_lost(self, exc):
        self.honeypot.sessions.pop(self._session_id, None)
        if self._session_id and self.honeypot.on_session_end:
            asyncio.create_task(self.honeypot.on_session_end(self._session_id))

    def session_requested(self):
        """Return the interactive shell session for this connection.

        asyncssh calls this (no args) when the client opens a session channel;
        it must return an SSHServerSession. This is the supported hook — passing
        the factory as process_factory/session_factory to create_server makes
        asyncssh call it with channel arguments it cannot accept.
        """
        return self.honeypot._create_session(self._session_id)

    def begin_auth(self, username: str) -> bool:
        self._auth_username = username
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        # Single source of truth for the accept/reject decision; the manager
        # callback only reports the same result, so the two can never diverge.
        success = self.honeypot._evaluate_auth(username, password)
        asyncio.create_task(
            self.honeypot._report_auth(self, username, password, success)
        )
        return success


class SSHHoneypot:
    """SSH Honeypot Service"""

    # Failure counters are keyed by a name the attacker chooses.
    MAX_TRACKED_USERS = 10_000

    def __init__(self, config: Dict[str, Any], logger, system_profile=None):
        self.config = config
        self.logger = logger
        self.port = config.get("port", 22)
        self.bind_address = config.get("bind_address", "0.0.0.0")
        self.system_profile = system_profile

        self.server = None
        self.on_connection: Optional[Callable] = None
        self.on_authentication: Optional[Callable] = None
        self.on_command: Optional[Callable] = None
        self.on_file_download: Optional[Callable] = None
        self.on_session_end: Optional[Callable] = None

        self.sessions = {}
        self._auth_failures: Dict[str, int] = {}

        # Accepted credentials and lockout policy, resolved once from config.
        raw_creds = config.get("credentials", DEFAULT_CREDENTIALS)
        self.accepted_credentials = {tuple(c) for c in raw_creds}
        self.accept_after_failures = config.get("accept_after_failures", 0)

        # Optional, default-off live payload capture for wget/curl. When enabled
        # the honeypot HOST fetches the URL itself and stores the bytes. This
        # makes outbound requests from the honeypot — only enable it behind
        # strict egress controls (see README "Network Recommendations").
        self.fetch_downloads = config.get("fetch_downloads", False)
        self.max_download_bytes = config.get("max_download_bytes", 10 * 1024 * 1024)
        self.download_timeout = config.get("download_timeout", 15)

        self.host_key = self._generate_host_key()

    def _generate_host_key(self) -> str:
        key_path = self.config.get("host_key_path", "config/ssh_host_key")
        if not os.path.exists(key_path):
            key = asyncssh.generate_private_key("ssh-rsa")
            os.makedirs(os.path.dirname(key_path), exist_ok=True)
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(key.export_private_key().decode())
            self.logger.info(f"Generated new SSH host key: {key_path}")
        return key_path

    async def start(self):
        self.logger.info(f"Starting SSH honeypot on {self.bind_address}:{self.port}")
        try:
            self.server = await asyncssh.create_server(
                lambda: HoneypotSSHServer(self),
                self.bind_address,
                self.port,
                server_host_keys=[self.host_key],
                server_version=self._ssh_version(),
            )
            self.logger.info(f"SSH honeypot listening on port {self.port}")
        except Exception as e:
            self.logger.error(f"Failed to start SSH honeypot: {e}")
            raise

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.logger.info("SSH honeypot stopped")

    def _ssh_version(self) -> str:
        """Version for the banner. The default would announce asyncssh."""
        profile = self.system_profile or SystemProfile()
        return profile.get_ssh_version()

    def _create_session(self, session_id: Optional[str] = None):
        fs = RealisticFilesystem(self.system_profile)
        return HoneypotSSHServerSession(
            functools.partial(self._session_callback, session_id),
            fs,
            system_profile=self.system_profile,
            username="root",
        )

    async def _session_callback(
        self, session_id: Optional[str], event_type: str, data: Any
    ):
        if event_type == "command":
            if self.on_command:
                await self.on_command(session_id, data)
        elif event_type == "download_attempt":
            url = data
            self.logger.warning(f"Download attempt: {url}")
            if self.fetch_downloads:
                asyncio.create_task(self._capture_download(session_id, url))

    async def _capture_download(self, session_id: Optional[str], url: str):
        """Fetch a URL an attacker tried to download and hand the bytes to the
        manager's capture pipeline. Size-capped, timed out and limited to public
        addresses; never executes anything. Only runs when `fetch_downloads` is enabled in config.
        """
        if not session_id or not self.on_file_download:
            return
        try:
            data = await download.fetch_public(
                url, self.max_download_bytes, self.download_timeout
            )
            if data:
                await self.on_file_download(session_id, url, data)
        except download.Refused as e:
            self.logger.warning(f"Download refused: {e}")
        except Exception as e:
            self.logger.error(f"Failed to capture download {url}: {e}")

    def _open_session(self, ip: str, port: int):
        from core.manager import HoneypotSession

        session = HoneypotSession(ip, port, "ssh", self.port)
        self.sessions[session.session_id] = session
        return session

    async def _announce(self, session, conn):
        """Tell the manager about a connection; drop it if the manager refuses."""
        if self.on_connection and await self.on_connection(session) is False:
            conn.abort()

    def _evaluate_auth(self, username: str, password: str) -> bool:
        """Decide whether a credential pair is accepted, updating the per-user
        failure counter. The single authority for the accept/reject decision.
        """
        if (username, password) in self.accepted_credentials:
            return True
        # Accept-all once a user has failed enough times (configurable lure).
        if (
            self.accept_after_failures > 0
            and self._auth_failures.get(username, 0) >= self.accept_after_failures
        ):
            return True
        if (
            username not in self._auth_failures
            and len(self._auth_failures) >= self.MAX_TRACKED_USERS
        ):
            self._auth_failures.clear()
        self._auth_failures[username] = self._auth_failures.get(username, 0) + 1
        return False

    async def _report_auth(
        self, server_instance, username: str, password: str, success: bool
    ):
        """Report an already-decided auth attempt to the manager callback."""
        self.logger.info(
            f"Auth attempt: {username}:{password} - "
            f"{'SUCCESS' if success else 'FAIL'}"
        )
        session_id = getattr(server_instance, "_session_id", None)
        if self.on_authentication and session_id:
            await self.on_authentication(session_id, username, password, success)


if __name__ == "__main__":
    import logging

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("SSHHoneypot")

    config = {"port": 2222, "bind_address": "0.0.0.0"}

    honeypot = SSHHoneypot(config, logger)

    async def test():
        await honeypot.start()
        print("\n[*] SSH Honeypot running on port 2222")
        print("[*] Try: ssh root@localhost -p 2222")
        print("[*] Password: root, 123456, or toor")
        print("[*] Press Ctrl+C to stop\n")
        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            await honeypot.stop()

    asyncio.run(test())
