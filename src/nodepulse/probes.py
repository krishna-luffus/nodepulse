from __future__ import annotations

from dataclasses import asdict, dataclass
import os
import platform
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class HostMetrics:
    """Point-in-time host CPU, memory, and disk utilization snapshot."""

    hostname: str
    cpu_count: int
    load_1m: float
    load_5m: float
    load_15m: float
    mem_total_mb: float
    mem_used_mb: float
    mem_percent: float
    disk_total_gb: float
    disk_used_gb: float
    disk_percent: float

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ServiceCheckResult:
    """Result of a single TCP, DNS, or HTTP health probe."""

    target: str
    check_type: str
    status: str  # "OK", "WARN", or "CRIT"
    latency_ms: float
    detail: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _read_linux_memory_mb() -> Tuple[float, float]:
    """Return (total_mb, used_mb) by parsing /proc/meminfo."""
    values_kb: Dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            parts = line.split(":")
            if len(parts) != 2:
                continue
            key = parts[0].strip()
            number = parts[1].strip().split()[0]
            if number.isdigit():
                values_kb[key] = int(number)

    total_kb = values_kb.get("MemTotal", 0)
    avail_kb = values_kb.get("MemAvailable", values_kb.get("MemFree", 0))
    used_kb = max(0, total_kb - avail_kb)
    return round(total_kb / 1024.0, 1), round(used_kb / 1024.0, 1)


def _read_macos_memory_mb() -> Tuple[float, float]:
    """Return (total_mb, used_mb) on macOS via sysctl hw.memsize and vm_stat."""
    total_bytes = int(
        subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip()
    )
    vm_out = subprocess.check_output(["vm_stat"], text=True)

    page_match = re.search(r"page size of (\d+) bytes", vm_out)
    page_size = int(page_match.group(1)) if page_match else 4096

    pages: Dict[str, int] = {}
    for line in vm_out.splitlines():
        match = re.match(r"^([^:]+):\s+(\d+)\.$", line.strip())
        if match:
            pages[match.group(1)] = int(match.group(2))

    # Active + wired + compressed pages approximate actively committed RAM on macOS.
    used_pages = (
        pages.get("Pages active", 0)
        + pages.get("Pages wired down", 0)
        + pages.get("Pages occupied by compressor", 0)
    )
    total_mb = round(total_bytes / (1024.0 * 1024.0), 1)
    used_mb = round((used_pages * page_size) / (1024.0 * 1024.0), 1)
    return total_mb, min(used_mb, total_mb)


def read_memory_mb() -> Tuple[float, float]:
    """Collect total and used physical memory in MiB for Linux or macOS."""
    system = platform.system()
    if system == "Linux" and os.path.exists("/proc/meminfo"):
        return _read_linux_memory_mb()
    if system == "Darwin":
        return _read_macos_memory_mb()
    raise RuntimeError(f"Unsupported OS for memory metrics: {system}")


def collect_host_metrics(disk_path: str = "/") -> HostMetrics:
    """Collect CPU load averages, memory usage, and disk utilization."""
    cpu_count = os.cpu_count() or 1
    load_1m, load_5m, load_15m = os.getloadavg()

    mem_total_mb, mem_used_mb = read_memory_mb()
    mem_percent = round((mem_used_mb / mem_total_mb) * 100.0, 1) if mem_total_mb > 0 else 0.0

    usage = shutil.disk_usage(disk_path)
    gib = 1024.0 ** 3
    disk_total_gb = round(usage.total / gib, 2)
    disk_used_gb = round(usage.used / gib, 2)
    disk_percent = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0

    return HostMetrics(
        hostname=socket.gethostname(),
        cpu_count=cpu_count,
        load_1m=round(load_1m, 2),
        load_5m=round(load_5m, 2),
        load_15m=round(load_15m, 2),
        mem_total_mb=mem_total_mb,
        mem_used_mb=mem_used_mb,
        mem_percent=mem_percent,
        disk_total_gb=disk_total_gb,
        disk_used_gb=disk_used_gb,
        disk_percent=disk_percent,
    )


def check_tcp_port(host: str, port: int, timeout_s: float = 2.0) -> ServiceCheckResult:
    """Verify TCP reachability and measure connection handshake latency."""
    target = f"{host}:{port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return ServiceCheckResult(
                target=target,
                check_type="tcp",
                status="OK",
                latency_ms=latency_ms,
                detail="TCP handshake succeeded",
            )
    except OSError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ServiceCheckResult(
            target=target,
            check_type="tcp",
            status="CRIT",
            latency_ms=latency_ms,
            detail=f"TCP connection failed: {exc}",
        )


def check_dns(hostname: str) -> ServiceCheckResult:
    """Resolve hostname via system DNS and record lookup latency."""
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(hostname, None)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        ips = sorted({entry[4][0] for entry in infos})
        return ServiceCheckResult(
            target=hostname,
            check_type="dns",
            status="OK",
            latency_ms=latency_ms,
            detail=f"Resolved to {', '.join(ips[:3])}",
        )
    except socket.gaierror as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ServiceCheckResult(
            target=hostname,
            check_type="dns",
            status="CRIT",
            latency_ms=latency_ms,
            detail=f"DNS resolution failed: {exc}",
        )


def check_http(
    url: str, timeout_s: float = 3.0, warn_ms: float = 1000.0
) -> ServiceCheckResult:
    """Send HTTP GET request and classify status and response latency."""
    start = time.perf_counter()
    req = urllib.request.Request(url, headers={"User-Agent": "nodepulse/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            code = resp.getcode()
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            if 200 <= code < 400:
                status = "WARN" if latency_ms >= warn_ms else "OK"
                return ServiceCheckResult(
                    target=url,
                    check_type="http",
                    status=status,
                    latency_ms=latency_ms,
                    detail=f"HTTP {code}",
                )
            return ServiceCheckResult(
                target=url,
                check_type="http",
                status="CRIT",
                latency_ms=latency_ms,
                detail=f"Unexpected HTTP {code}",
            )
    except urllib.error.HTTPError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ServiceCheckResult(
            target=url,
            check_type="http",
            status="CRIT",
            latency_ms=latency_ms,
            detail=f"HTTP {exc.code}",
        )
    except urllib.error.URLError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ServiceCheckResult(
            target=url,
            check_type="http",
            status="CRIT",
            latency_ms=latency_ms,
            detail=f"Request failed: {exc.reason}",
        )


def evaluate_host_alerts(
    metrics: HostMetrics,
    load_ratio_warn: float = 1.0,
    load_ratio_crit: float = 2.0,
    mem_warn: float = 85.0,
    mem_crit: float = 95.0,
    disk_warn: float = 80.0,
    disk_crit: float = 90.0,
) -> List[Tuple[str, str, str]]:
    """Evaluate threshold breaches for CPU load/core, memory, and disk."""
    alerts: List[Tuple[str, str, str]] = []
    load_ratio = metrics.load_1m / max(metrics.cpu_count, 1)

    checks = [
        ("cpu_load", load_ratio, load_ratio_warn, load_ratio_crit,
         f"1m load {metrics.load_1m} across {metrics.cpu_count} cores (ratio {load_ratio:.2f})"),
        ("memory", metrics.mem_percent, mem_warn, mem_crit,
         f"Memory usage at {metrics.mem_percent}% ({metrics.mem_used_mb}/{metrics.mem_total_mb} MiB)"),
        ("disk", metrics.disk_percent, disk_warn, disk_crit,
         f"Disk usage at {metrics.disk_percent}% ({metrics.disk_used_gb}/{metrics.disk_total_gb} GiB)"),
    ]

    for source, value, warn_t, crit_t, msg in checks:
        if value >= crit_t:
            alerts.append(("CRIT", source, msg))
        elif value >= warn_t:
            alerts.append(("WARN", source, msg))

    return alerts
