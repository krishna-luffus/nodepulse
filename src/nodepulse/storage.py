from __future__ import annotations

from datetime import datetime, timezone
import os
import sqlite3
from typing import Any, Dict, List, Optional

from .probes import HostMetrics, ServiceCheckResult

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metric_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    recorded_at TEXT NOT NULL,
    cpu_count INTEGER NOT NULL,
    load_1m REAL NOT NULL,
    mem_percent REAL NOT NULL,
    disk_percent REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS service_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    recorded_at TEXT NOT NULL,
    target TEXT NOT NULL,
    check_type TEXT NOT NULL,
    status TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    recorded_at TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_host_time
    ON metric_snapshots(host_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_checks_target_time
    ON service_checks(target, recorded_at DESC);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TelemetryStore:
    """SQLite persistence and SLA reporting layer for nodepulse."""

    def __init__(self, db_path: str) -> None:
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "TelemetryStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ensure_host(self, hostname: str) -> int:
        now = _utc_now_iso()
        self.conn.execute(
            "INSERT OR IGNORE INTO hosts (hostname, created_at) VALUES (?, ?)",
            (hostname, now),
        )
        row = self.conn.execute(
            "SELECT id FROM hosts WHERE hostname = ?",
            (hostname,),
        ).fetchone()
        self.conn.commit()
        return int(row["id"])

    def record_snapshot(
        self, metrics: HostMetrics, recorded_at: Optional[str] = None
    ) -> None:
        host_id = self._ensure_host(metrics.hostname)
        ts = recorded_at or _utc_now_iso()
        self.conn.execute(
            """
            INSERT INTO metric_snapshots
                (host_id, recorded_at, cpu_count, load_1m, mem_percent, disk_percent)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                host_id,
                ts,
                metrics.cpu_count,
                metrics.load_1m,
                metrics.mem_percent,
                metrics.disk_percent,
            ),
        )
        self.conn.commit()

    def record_service_check(
        self,
        hostname: str,
        result: ServiceCheckResult,
        recorded_at: Optional[str] = None,
    ) -> None:
        host_id = self._ensure_host(hostname)
        ts = recorded_at or _utc_now_iso()
        self.conn.execute(
            """
            INSERT INTO service_checks
                (host_id, recorded_at, target, check_type, status, latency_ms, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                host_id,
                ts,
                result.target,
                result.check_type,
                result.status,
                result.latency_ms,
                result.detail,
            ),
        )
        self.conn.commit()

    def record_alert(
        self,
        hostname: str,
        severity: str,
        source: str,
        message: str,
        recorded_at: Optional[str] = None,
    ) -> None:
        host_id = self._ensure_host(hostname)
        ts = recorded_at or _utc_now_iso()
        self.conn.execute(
            """
            INSERT INTO alerts (host_id, recorded_at, severity, source, message)
            VALUES (?, ?, ?, ?, ?)
            """,
            (host_id, ts, severity, source, message),
        )
        self.conn.commit()

    def get_host_summaries(self, days: int = 7) -> List[Dict[str, Any]]:
        """Aggregate sample counts, average load, memory, and max disk per host."""
        rows = self.conn.execute(
            """
            SELECT
                h.hostname,
                COUNT(m.id) AS sample_count,
                ROUND(AVG(m.load_1m), 2) AS avg_load_1m,
                ROUND(AVG(m.mem_percent), 1) AS avg_mem_percent,
                ROUND(MAX(m.disk_percent), 1) AS max_disk_percent,
                MAX(m.recorded_at) AS last_seen
            FROM hosts h
            JOIN metric_snapshots m ON m.host_id = h.id
            WHERE datetime(m.recorded_at) >= datetime('now', ?)
            GROUP BY h.id, h.hostname
            ORDER BY h.hostname ASC
            """,
            (f"-{int(days)} days",),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_service_sla(self, days: int = 7) -> List[Dict[str, Any]]:
        """Compute probe counts, OK uptime percentage, and average latency per target."""
        rows = self.conn.execute(
            """
            SELECT
                target,
                check_type,
                COUNT(*) AS total_checks,
                SUM(CASE WHEN status = 'OK' THEN 1 ELSE 0 END) AS ok_checks,
                ROUND(
                    SUM(CASE WHEN status = 'OK' THEN 100.0 ELSE 0.0 END) / COUNT(*),
                    2
                ) AS uptime_percent,
                ROUND(AVG(latency_ms), 2) AS avg_latency_ms
            FROM service_checks
            WHERE datetime(recorded_at) >= datetime('now', ?)
            GROUP BY target, check_type
            ORDER BY uptime_percent ASC, target ASC
            """,
            (f"-{int(days)} days",),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_recent_alerts(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return the most recent alert records joined with hostnames."""
        rows = self.conn.execute(
            """
            SELECT
                a.recorded_at,
                h.hostname,
                a.severity,
                a.source,
                a.message
            FROM alerts a
            JOIN hosts h ON h.id = a.host_id
            ORDER BY a.recorded_at DESC, a.id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        return [dict(row) for row in rows]
