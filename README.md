# nodepulse

Lightweight Linux & macOS server health monitor, network probe runner, and SQLite SLA reporter built with Python standard library (`sqlite3`, `socket`, `urllib`, `shutil`) and Bash/systemd integration.

## Features
- **Host Telemetry:** CPU load average vs. core count, physical memory utilization (`/proc/meminfo` on Linux, `sysctl`/`vm_stat` on macOS), and disk utilization.
- **Network & Service Probes:** TCP port handshake latency, DNS resolution checks, and HTTP health checks with Nagios-style exit codes (`0` OK, `1` WARN, `2` CRIT).
- **SQLite Telemetry & SLA Queries:** Persists snapshots, service probe outcomes, and alerts into normalized SQLite tables (`hosts`, `metric_snapshots`, `service_checks`, `alerts`) and computes per-target uptime SLA % and average latency.
- **Ops Ready:** `--json` output, Bash runner (`scripts/health_check.sh`), and `systemd` service/timer definitions (`deploy/`).

## Quick Start

```bash
# Run a live check with TCP, DNS, and HTTP probes
PYTHONPATH=src python3 -m nodepulse.cli --db ./data/telemetry.db check \
  --dns localhost \
  --tcp 127.0.0.1:22

# Query 7-day host summaries and service SLA uptime %
PYTHONPATH=src python3 -m nodepulse.cli --db ./data/telemetry.db report --days 7

# View recent alerts
PYTHONPATH=src python3 -m nodepulse.cli --db ./data/telemetry.db alerts --limit 10

# Run the test suite
python3 -m unittest discover -s tests -v
```
