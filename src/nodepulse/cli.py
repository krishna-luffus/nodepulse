from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, Tuple

from .probes import (
    ServiceCheckResult,
    check_dns,
    check_http,
    check_tcp_port,
    collect_host_metrics,
    evaluate_host_alerts,
)
from .storage import TelemetryStore

DEFAULT_DB = os.path.join(
    os.path.expanduser("~"), ".local", "share", "nodepulse", "telemetry.db"
)

EXIT_OK = 0
EXIT_WARN = 1
EXIT_CRIT = 2


def _parse_tcp_target(raw: str) -> Tuple[str, int]:
    if ":" not in raw:
        raise ValueError(f"Expected host:port for --tcp, got '{raw}'")
    host, port_str = raw.rsplit(":", 1)
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"TCP port out of range: {port}")
    return host.strip(), port


def _worst_exit_code(
    host_alerts: List[Tuple[str, str, str]], checks: List[ServiceCheckResult]
) -> int:
    severities = [sev for sev, _, _ in host_alerts] + [c.status for c in checks]
    if "CRIT" in severities:
        return EXIT_CRIT
    if "WARN" in severities:
        return EXIT_WARN
    return EXIT_OK


def _run_check(args: argparse.Namespace) -> int:
    metrics = collect_host_metrics(disk_path=args.disk_path)
    host_alerts = evaluate_host_alerts(
        metrics,
        mem_warn=args.mem_warn,
        mem_crit=args.mem_crit,
        disk_warn=args.disk_warn,
        disk_crit=args.disk_crit,
    )

    checks: List[ServiceCheckResult] = []
    for raw_tcp in args.tcp:
        host, port = _parse_tcp_target(raw_tcp)
        checks.append(check_tcp_port(host, port))
    for domain in args.dns:
        checks.append(check_dns(domain))
    for url in args.http:
        checks.append(check_http(url))

    with TelemetryStore(args.db) as store:
        store.record_snapshot(metrics)
        for sev, source, msg in host_alerts:
            store.record_alert(metrics.hostname, sev, source, msg)
        for check in checks:
            store.record_service_check(metrics.hostname, check)
            if check.status in ("WARN", "CRIT"):
                store.record_alert(
                    metrics.hostname,
                    check.status,
                    f"{check.check_type}:{check.target}",
                    check.detail,
                )

    exit_code = _worst_exit_code(host_alerts, checks)
    payload = {
        "status": {EXIT_OK: "OK", EXIT_WARN: "WARN", EXIT_CRIT: "CRIT"}[exit_code],
        "host": metrics.to_dict(),
        "alerts": [
            {"severity": sev, "source": src, "message": msg}
            for sev, src, msg in host_alerts
        ],
        "service_checks": [c.to_dict() for c in checks],
    }

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"[{payload['status']}] {metrics.hostname} | "
            f"Load(1m): {metrics.load_1m}/{metrics.cpu_count}c | "
            f"Mem: {metrics.mem_percent}% ({metrics.mem_used_mb}/{metrics.mem_total_mb} MiB) | "
            f"Disk({args.disk_path}): {metrics.disk_percent}% "
            f"({metrics.disk_used_gb}/{metrics.disk_total_gb} GiB)"
        )
        for check in checks:
            print(
                f"  - [{check.status}] {check.check_type.upper()} {check.target} "
                f"({check.latency_ms} ms): {check.detail}"
            )
        for sev, src, msg in host_alerts:
            print(f"  ! [{sev}] {src}: {msg}")

    return exit_code


def _run_report(args: argparse.Namespace) -> int:
    with TelemetryStore(args.db) as store:
        hosts = store.get_host_summaries(days=args.days)
        services = store.get_service_sla(days=args.days)

    if args.json:
        print(json.dumps({"hosts": hosts, "services": services}, indent=2))
        return EXIT_OK

    print(f"=== Host Summary (Last {args.days} days) ===")
    if not hosts:
        print("  (no snapshots recorded)")
    for row in hosts:
        print(
            f"  {row['hostname']}: samples={row['sample_count']} "
            f"avg_load={row['avg_load_1m']} avg_mem={row['avg_mem_percent']}% "
            f"max_disk={row['max_disk_percent']}% last={row['last_seen']}"
        )

    print(f"\n=== Service SLA (Last {args.days} days) ===")
    if not services:
        print("  (no service checks recorded)")
    for row in services:
        print(
            f"  [{row['check_type'].upper()}] {row['target']}: "
            f"uptime={row['uptime_percent']}% ({row['ok_checks']}/{row['total_checks']}) "
            f"avg_latency={row['avg_latency_ms']} ms"
        )
    return EXIT_OK


def _run_alerts(args: argparse.Namespace) -> int:
    with TelemetryStore(args.db) as store:
        alerts = store.get_recent_alerts(limit=args.limit)

    if args.json:
        print(json.dumps({"alerts": alerts}, indent=2))
        return EXIT_OK

    if not alerts:
        print("No alerts recorded.")
        return EXIT_OK

    for row in alerts:
        print(
            f"{row['recorded_at']} [{row['severity']}] {row['hostname']} "
            f"({row['source']}): {row['message']}"
        )
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nodepulse",
        description="Server health, network probe, and SQLite telemetry CLI.",
    )
    parser.add_argument(
        "--db",
        default=DEFAULT_DB,
        help=f"Path to SQLite telemetry database (default: {DEFAULT_DB})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="Run host and network probes")
    check_p.add_argument("--disk-path", default="/", help="Filesystem path to measure")
    check_p.add_argument("--tcp", action="append", default=[], help="Probe host:port")
    check_p.add_argument("--dns", action="append", default=[], help="Resolve hostname")
    check_p.add_argument("--http", action="append", default=[], help="Probe HTTP/S URL")
    check_p.add_argument("--mem-warn", type=float, default=85.0)
    check_p.add_argument("--mem-crit", type=float, default=95.0)
    check_p.add_argument("--disk-warn", type=float, default=80.0)
    check_p.add_argument("--disk-crit", type=float, default=90.0)
    check_p.add_argument("--json", action="store_true", help="Output JSON")
    check_p.set_defaults(func=_run_check)

    report_p = sub.add_parser("report", help="Show SQL host and SLA uptime summary")
    report_p.add_argument("--days", type=int, default=7)
    report_p.add_argument("--json", action="store_true", help="Output JSON")
    report_p.set_defaults(func=_run_report)

    alerts_p = sub.add_parser("alerts", help="Show recent alerts from SQLite")
    alerts_p.add_argument("--limit", type=int, default=20)
    alerts_p.add_argument("--json", action="store_true", help="Output JSON")
    alerts_p.set_defaults(func=_run_alerts)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
