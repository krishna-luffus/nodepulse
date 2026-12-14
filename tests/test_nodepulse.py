from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from nodepulse.cli import EXIT_CRIT, EXIT_OK, main
from nodepulse.probes import (
    HostMetrics,
    ServiceCheckResult,
    check_dns,
    check_http,
    check_tcp_port,
    collect_host_metrics,
    evaluate_host_alerts,
)
from nodepulse.storage import TelemetryStore


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b'{"status":"healthy"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class NodePulseTests(unittest.TestCase):
    def test_collect_host_metrics(self) -> None:
        metrics = collect_host_metrics("/")
        self.assertGreaterEqual(metrics.cpu_count, 1)
        self.assertGreater(metrics.mem_total_mb, 0)
        self.assertGreater(metrics.disk_total_gb, 0)
        self.assertGreaterEqual(metrics.disk_percent, 0.0)

    def test_evaluate_host_alerts_thresholds(self) -> None:
        metrics = HostMetrics(
            hostname="rack01-node04",
            cpu_count=4,
            load_1m=9.0,  # ratio 2.25 -> CRIT
            load_5m=6.0,
            load_15m=4.0,
            mem_total_mb=16384.0,
            mem_used_mb=14400.0,
            mem_percent=87.9,  # WARN
            disk_total_gb=500.0,
            disk_used_gb=250.0,
            disk_percent=50.0,  # OK
        )
        alerts = evaluate_host_alerts(metrics)
        by_source = {src: sev for sev, src, _ in alerts}
        self.assertEqual(by_source["cpu_load"], "CRIT")
        self.assertEqual(by_source["memory"], "WARN")
        self.assertNotIn("disk", by_source)

    def test_tcp_probe_open_and_closed(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        open_port = sock.getsockname()[1]
        try:
            ok_res = check_tcp_port("127.0.0.1", open_port, timeout_s=1.0)
            self.assertEqual(ok_res.status, "OK")
            self.assertGreaterEqual(ok_res.latency_ms, 0.0)
        finally:
            sock.close()

        closed_res = check_tcp_port("127.0.0.1", open_port, timeout_s=0.5)
        self.assertEqual(closed_res.status, "CRIT")

    def test_dns_localhost(self) -> None:
        res = check_dns("localhost")
        self.assertEqual(res.status, "OK")

    def test_http_probe_local_server(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _HealthHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            res = check_http(f"http://127.0.0.1:{port}/health", timeout_s=2.0)
            self.assertEqual(res.status, "OK")
            self.assertEqual(res.detail, "HTTP 200")
        finally:
            server.shutdown()
            server.server_close()

    def test_storage_sla_and_alerts_sql(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "telemetry.db")
            with TelemetryStore(db_path) as store:
                m = collect_host_metrics("/")
                store.record_snapshot(m)
                store.record_service_check(
                    m.hostname,
                    ServiceCheckResult("127.0.0.1:5432", "tcp", "OK", 1.2, "OK"),
                )
                store.record_service_check(
                    m.hostname,
                    ServiceCheckResult("127.0.0.1:5432", "tcp", "CRIT", 500.0, "Refused"),
                )
                store.record_alert(m.hostname, "CRIT", "tcp:127.0.0.1:5432", "Refused")

                hosts = store.get_host_summaries(days=7)
                self.assertEqual(len(hosts), 1)
                self.assertEqual(hosts[0]["sample_count"], 1)

                sla = store.get_service_sla(days=7)
                self.assertEqual(len(sla), 1)
                self.assertEqual(sla[0]["total_checks"], 2)
                self.assertEqual(sla[0]["ok_checks"], 1)
                self.assertEqual(sla[0]["uptime_percent"], 50.0)

                alerts = store.get_recent_alerts(limit=5)
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["severity"], "CRIT")

    def test_cli_end_to_end_exit_codes(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        open_port = sock.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "cli.db")
            try:
                rc_ok = main(
                    [
                        "--db",
                        db_path,
                        "check",
                        "--mem-warn",
                        "99.9",
                        "--mem-crit",
                        "100.0",
                        "--disk-warn",
                        "99.9",
                        "--disk-crit",
                        "100.0",
                        "--tcp",
                        f"127.0.0.1:{open_port}",
                        "--json",
                    ]
                )
                self.assertEqual(rc_ok, EXIT_OK)
            finally:
                sock.close()

            rc_crit = main(["--db", db_path, "check", "--tcp", f"127.0.0.1:{open_port}"])
            self.assertEqual(rc_crit, EXIT_CRIT)
            self.assertEqual(main(["--db", db_path, "report"]), EXIT_OK)
            self.assertEqual(main(["--db", db_path, "alerts"]), EXIT_OK)


if __name__ == "__main__":
    unittest.main()
