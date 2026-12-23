"""
System Identity Profile
Generates and persists a randomized but internally consistent system identity.
Used by SSH, HTTP, and MySQL honeypots for anti-fingerprinting.
"""

import json
import os
import random
import time
from dataclasses import dataclass, field, asdict
from typing import List


# Realistic component pools
_HOSTNAMES = [
    "web01",
    "web02",
    "srv01",
    "prod-app1",
    "dev-server",
    "db-primary",
    "mail01",
    "gateway",
    "node1",
    "backend01",
    "api-server",
    "staging",
    "monitor",
    "jump01",
    "bastion",
    "worker01",
    "app-prod-1",
    "infra01",
]

_KERNEL_VERSIONS = [
    "5.4.0-150-generic",
    "5.15.0-76-generic",
    "5.15.0-56-generic",
    "5.15.0-91-generic",
    "5.19.0-46-generic",
    "6.2.0-26-generic",
    "6.5.0-14-generic",
    "5.4.0-169-generic",
    "5.15.0-100-generic",
]

_CPU_MODELS = [
    "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
    "Intel(R) Xeon(R) CPU E5-2690 v3 @ 2.60GHz",
    "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz",
    "AMD EPYC 7502 32-Core Processor",
    "Intel(R) Xeon(R) Gold 6230 CPU @ 2.10GHz",
    "Intel(R) Xeon(R) CPU E5-2650 v2 @ 2.60GHz",
    "AMD EPYC 7742 64-Core Processor",
    "Intel(R) Xeon(R) Platinum 8275CL CPU @ 3.00GHz",
]

_DISTRO_VERSIONS = [
    ("Ubuntu", "22.04.3 LTS", "Jammy Jellyfish", "ubuntu", "22.04"),
    ("Ubuntu", "20.04.6 LTS", "Focal Fossa", "ubuntu", "20.04"),
    ("Ubuntu", "22.04.2 LTS", "Jammy Jellyfish", "ubuntu", "22.04"),
]

_MYSQL_VERSIONS = [
    "5.7.33-0ubuntu0.18.04.1",
    "5.7.42-0ubuntu0.18.04.1",
    "8.0.33-0ubuntu0.22.04.2",
    "8.0.35-0ubuntu0.22.04.1",
    "5.7.38-log",
]

_APACHE_VERSIONS = [
    "Apache/2.4.41 (Ubuntu)",
    "Apache/2.4.52 (Ubuntu)",
    "Apache/2.4.29 (Ubuntu)",
    "Apache/2.4.54 (Debian)",
]

_NGINX_VERSIONS = [
    "nginx/1.18.0 (Ubuntu)",
    "nginx/1.22.1",
    "nginx/1.24.0 (Ubuntu)",
    "nginx/1.20.2",
]

_PHP_VERSIONS = ["7.4.33", "8.0.30", "8.1.25", "8.2.12", "7.2.10"]


def _random_mac() -> str:
    """Generate a random MAC address with common OUI prefixes."""
    ouis = ["52:54:00", "00:16:3e", "02:42:ac", "08:00:27", "fa:16:3e"]
    oui = random.choice(ouis)
    suffix = ":".join(f"{random.randint(0,255):02x}" for _ in range(3))
    return f"{oui}:{suffix}"


def _random_ip() -> str:
    """Generate a random private IP."""
    nets = [
        (10, random.randint(0, 255), random.randint(0, 255), random.randint(2, 250)),
        (172, random.randint(16, 31), random.randint(0, 255), random.randint(2, 250)),
        (192, 168, random.randint(0, 255), random.randint(2, 250)),
    ]
    octets = random.choice(nets)
    return ".".join(str(o) for o in octets)


@dataclass
class SystemProfile:
    hostname: str = ""
    domain: str = ""
    kernel_version: str = ""
    kernel_build_date: str = ""
    cpu_model: str = ""
    cpu_cores: int = 2
    memory_mb: int = 4096
    uptime_start: float = 0.0
    ip_address: str = ""
    mac_address: str = ""
    distro_name: str = ""
    distro_version: str = ""
    distro_codename: str = ""
    distro_id: str = ""
    distro_version_id: str = ""
    mysql_version: str = ""
    apache_version: str = ""
    nginx_version: str = ""
    php_version: str = ""
    server_personality: str = "apache"  # 'apache' or 'nginx'
    ssh_port: int = 22
    http_port: int = 80
    mysql_port: int = 3306

    def get_uname_a(self) -> str:
        return (
            f"Linux {self.hostname} {self.kernel_version} "
            f"#1 SMP {self.kernel_build_date} x86_64 x86_64 x86_64 GNU/Linux"
        )

    def get_ssh_version(self) -> str:
        """OpenSSH version string as shipped by this distro release."""
        if self.distro_version_id == "20.04":
            return "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"
        return "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

    def get_uptime_seconds(self) -> float:
        return time.time() - self.uptime_start

    def get_proc_version(self) -> str:
        return (
            f"Linux version {self.kernel_version} "
            f"(buildd@lcy02-amd64-032) (gcc version 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04)) "
            f"#1 SMP {self.kernel_build_date}"
        )

    def get_os_release(self) -> str:
        return (
            f'PRETTY_NAME="{self.distro_name} {self.distro_version}"\n'
            f'NAME="{self.distro_name}"\n'
            f'VERSION_ID="{self.distro_version_id}"\n'
            f'VERSION="{self.distro_version}"\n'
            f"VERSION_CODENAME={self.distro_codename.lower()}\n"
            f"ID={self.distro_id}\n"
            f"ID_LIKE=debian\n"
            f'HOME_URL="https://www.ubuntu.com/"\n'
            f'SUPPORT_URL="https://help.ubuntu.com/"\n'
            f'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
            f'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\n'
        )

    def get_proc_cpuinfo(self) -> str:
        lines = []
        for i in range(self.cpu_cores):
            lines.append(f"processor\t: {i}")
            lines.append(
                f"vendor_id\t: {'GenuineIntel' if 'Intel' in self.cpu_model else 'AuthenticAMD'}"
            )
            lines.append(f"cpu family\t: 6")
            lines.append(f"model\t\t: 85")
            lines.append(f"model name\t: {self.cpu_model}")
            lines.append(f"stepping\t: 7")
            lines.append(f"cpu MHz\t\t: {random.uniform(2000, 3500):.3f}")
            lines.append(f"cache size\t: 36608 KB")
            lines.append(f"physical id\t: 0")
            lines.append(f"siblings\t: {self.cpu_cores}")
            lines.append(f"core id\t\t: {i}")
            lines.append(f"cpu cores\t: {self.cpu_cores}")
            lines.append(f"bogomips\t: {random.uniform(4000, 7000):.2f}")
            lines.append(
                f"flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch fsgsbase bmi1 avx2 bmi2 rdseed adx clflushopt"
            )
            lines.append("")
        return "\n".join(lines)

    def get_proc_meminfo(self) -> str:
        total_kb = self.memory_mb * 1024
        free_kb = int(total_kb * random.uniform(0.15, 0.45))
        avail_kb = int(total_kb * random.uniform(0.25, 0.55))
        buffers_kb = int(total_kb * random.uniform(0.02, 0.08))
        cached_kb = int(total_kb * random.uniform(0.15, 0.35))
        return (
            f"MemTotal:       {total_kb:>8} kB\n"
            f"MemFree:        {free_kb:>8} kB\n"
            f"MemAvailable:   {avail_kb:>8} kB\n"
            f"Buffers:        {buffers_kb:>8} kB\n"
            f"Cached:         {cached_kb:>8} kB\n"
            f"SwapTotal:      {total_kb // 2:>8} kB\n"
            f"SwapFree:       {total_kb // 2:>8} kB\n"
        )

    def get_proc_uptime(self) -> str:
        up = self.get_uptime_seconds()
        idle = up * random.uniform(0.8, 0.95)
        return f"{up:.2f} {idle:.2f}"

    def get_proc_loadavg(self) -> str:
        l1 = random.uniform(0.01, 1.5)
        l5 = random.uniform(0.01, 1.2)
        l15 = random.uniform(0.01, 1.0)
        running = random.randint(1, 3)
        total = random.randint(100, 250)
        last_pid = random.randint(5000, 30000)
        return f"{l1:.2f} {l5:.2f} {l15:.2f} {running}/{total} {last_pid}"

    def get_hostname_file(self) -> str:
        return self.hostname + "\n"


def generate_profile() -> SystemProfile:
    """Generate a randomized but internally consistent system profile."""
    distro = random.choice(_DISTRO_VERSIONS)
    build_dates = [
        "Tue Nov 22 19:54:14 UTC 2022",
        "Thu Jun 15 14:23:56 UTC 2023",
        "Mon Sep 18 09:12:33 UTC 2023",
        "Wed Jan 10 08:45:21 UTC 2024",
        "Fri Mar 22 11:34:09 UTC 2024",
    ]

    memory_choices = [1024, 2048, 4096, 8192, 16384, 32768]
    core_choices = [1, 2, 4, 8, 16]

    profile = SystemProfile(
        hostname=random.choice(_HOSTNAMES),
        domain="localdomain",
        kernel_version=random.choice(_KERNEL_VERSIONS),
        kernel_build_date=random.choice(build_dates),
        cpu_model=random.choice(_CPU_MODELS),
        cpu_cores=random.choice(core_choices),
        memory_mb=random.choice(memory_choices),
        uptime_start=time.time() - random.uniform(86400, 86400 * 180),
        ip_address=_random_ip(),
        mac_address=_random_mac(),
        distro_name=distro[0],
        distro_version=distro[1],
        distro_codename=distro[2],
        distro_id=distro[3],
        distro_version_id=distro[4],
        mysql_version=random.choice(_MYSQL_VERSIONS),
        apache_version=random.choice(_APACHE_VERSIONS),
        nginx_version=random.choice(_NGINX_VERSIONS),
        php_version=random.choice(_PHP_VERSIONS),
        server_personality=random.choice(["apache", "nginx"]),
    )
    return profile


def load_or_generate(config_path: str = "config/system_profile.json") -> SystemProfile:
    """Load profile from disk or generate a new one."""
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            data = json.load(f)
        return SystemProfile(**data)

    profile = generate_profile()
    os.makedirs(os.path.dirname(config_path), exist_ok=True)
    with open(config_path, "w") as f:
        json.dump(asdict(profile), f, indent=2)
    return profile
