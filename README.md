<p align="center">
  <img src="docs/rampart-logo.png" alt="Rampart Logo" width="112" />
</p>

<h1 align="center">Rampart</h1>

<p align="center">
  <strong>One hardened perimeter. Dozens of sovereign workloads. Full-stack visibility.</strong><br/>
  Self-hosted Linux VPS monitor, threat intelligence sentinel, and Windows desktop control center.
</p>

<p align="center">
  <a href="https://github.com/mbogdanov/server-status-monitor/actions/workflows/ci.yml"><img src="https://github.com/mbogdanov/server-status-monitor/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg?logo=python&logoColor=white" alt="Python 3.10+" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-green.svg" alt="Security Policy" /></a>
</p>

![Rampart Defense-in-Depth Architecture](docs/rampart-hero.jpg)

A lightweight, self-hosted **Linux VPS Monitor, Threat Intelligence Sentinel, and Windows Desktop Control Center** built with Python, CustomTkinter, pywebview, and Tailwind CSS — and the observability/defense plane of the **Rampart** hardened cloud architecture.

Monitor uptime (ICMP, TCP, HTTP/HTTPS), inspect live CPU/RAM/Disk processes, track perimeter attacks (SSH brute-force, Fail2Ban, reverse-proxy probes), monitor file integrity (FIM), and dispatch instant email/SMS/toast alerts — all from a clean web dashboard or native Windows system-tray desktop app.

> Looking for the executive overview, defense-in-depth diagram, compliance checklist, and hardening roadmap for security professionals? See **[docs/MARKETING.md](docs/MARKETING.md)**.

![Rampart Control Center Dashboard](docs/screenshot-dashboard.png)

---

## Features

- **Multi-Protocol Uptime Monitoring (`monitor_engine.py`)**
  - Concurrent ICMP ping, TCP port probes (e.g. SSH port 22), and HTTP/HTTPS endpoint checks with configurable check intervals, timeouts, and failure thresholds.
- **Native Windows Desktop & System Tray App (`app.py`, `desktop_app.py`, `gui.py`, `tray_manager.py`)**
  - Dynamic green / yellow / red system-tray status icons, hover latency tooltips, Windows toast notifications (`notifier.py`), optional start-with-Windows toggle, and both a native CustomTkinter UI and a pywebview Edge WebView2 wrapper.
- **Deep Resource Inspector (`resource_inspector_dialog.py`, `remote_ops.py`)**
  - Live CPU, memory, and disk usage breakdown across running processes and containers over SSH.
- **Elastic Security Sentinel & File Integrity Daemon (`ingestor.py`, `dispatcher.py`)**
  - Ingests SSH brute-force attempts, Fail2Ban bans, and web probes into Elasticsearch (`127.0.0.1:9200`).
  - Real-time File Integrity Monitoring (FIM) for critical system files (`/root/.ssh/authorized_keys`, `/etc/passwd`, `/etc/sudoers`, `/etc/crontab`, reverse-proxy configs) and project directories.
  - Active SSH session monitoring with trusted-IP allowlisting, instant SMTP/SMS alert dispatch, and optional emergency lockdown.
- **Web Control Center (`web_index.html`)**
  - Responsive dark-mode control panel with live service health, threat feed, IP route tracing, service restart controls, and out-of-band VNC console launcher.

---

## Security & Active Defense Highlights

Designed to give solo developers and small teams practical, self-hosted intrusion defense without paid SIEM/EDR lock-in:

- **Active Intruder Blocking & Fail2Ban Auto-Banning (`ingestor.py`, `remote_ops.py`)**
  - One-click IP ban/unban and automated threshold-based auto-banning (`/auto-ban`) of repeat SSH brute-force and reverse-proxy probe offenders via Fail2Ban.
- **Live SSH Intruder Detection & Session Termination (`ingestor.py`, `remote_ops.py`)**
  - Continuously monitors active SSH sessions against your `TRUSTED_IPS` allowlist, terminates unauthorized sessions immediately (`SIGKILL`), and can ban the source IP in Fail2Ban simultaneously.
- **Real-Time File Integrity Monitoring (FIM) (`ingestor.py`)**
  - Tracks cryptographic baseline hashes for high-value system files (`/root/.ssh/authorized_keys`, `/etc/passwd`, `/etc/sudoers`, `/etc/crontab`, `systemd` units, reverse-proxy configs) and watched webroots, with inode-aware baseline reuse and on-demand re-baselining (`/rebaseline-fim`).
- **Threat Intelligence & Forensic Emergency Lockdown (`ingestor.py`, `dispatcher.py`)**
  - Indexes perimeter attacks into Elasticsearch with concurrent, cached GeoIP/ASN/ISP entity classification (`ipwho.is` with negative-cache TTL and singleflight deduplication).
  - Captures a forensic system snapshot bundle on critical intrusion, dispatches instant SMTP/SMS/Windows toast alerts, and supports automated emergency host shutdown.
- **Hardened Control Plane (`ingestor.py`, `remote_ops.py`, `desktop_app.py`)**
  - Exposes the Sentinel JSON API on loopback only (`127.0.0.1:9201`), enforces `X-Sentinel-Token` with constant-time `hmac.compare_digest` verification, and passes tokens over SSH `stdin` (never in process args or URLs).
  - Injects `X-Monitor-Api-Key` via an authenticated single-use loopback proxy inside `desktop_app.py`.

---

## Project Structure

| File | Purpose |
| --- | --- |
| `docs/MARKETING.md` | Rampart sales one-pager, architecture diagram, and security professional brief |
| `docs/rampart-logo.png` / `docs/rampart-hero.jpg` | Official Rampart logo mark and hero visual assets |
| `app.py` | Main launcher for the CustomTkinter desktop app & tray icon |
| `desktop_app.py` | Native pywebview (Edge WebView2) wrapper connected to the web dashboard |
| `gui.py` | Full CustomTkinter desktop dashboard UI |
| `web_index.html` | Self-hosted web dashboard frontend |
| `monitor_engine.py` | Multi-threaded ICMP, TCP, and HTTP/HTTPS health checker |
| `remote_ops.py` | SSH remote operations & Sentinel API client |
| `resource_inspector_dialog.py` | Live CPU, RAM, and filesystem process inspector dialog |
| `ingestor.py` | Linux VPS security sentinel & FIM daemon (JSON API on `127.0.0.1:9201`) |
| `dispatcher.py` | SMTP email / SMS alert & emergency lockdown dispatcher |
| `notifier.py` | Windows toast & audio alert notifier |
| `tray_manager.py` | System tray icon & quick-actions manager |
| `config.py` / `config.example.json` | Configuration loader and sample monitor definitions |

---

## Quick Start

### 1. Clone & Install Dependencies

```bash
git clone https://github.com/mbogdanov/server-status-monitor.git
cd server-status-monitor
pip install -r requirements.txt
```

### 2. Configure Your Server & Endpoints

Copy the example config and environment template:

```bash
cp config.example.json config.json
cp .env.example .env
```

Edit `config.json` with your server's IP/hostname and HTTP endpoints, and configure the environment variables in `.env.example`:

- `MONITOR_BASE_URL` & `MONITOR_API_KEY` — Dashboard URL and optional API key (injected as an `X-Monitor-Api-Key` header via an authenticated single-use loopback proxy; never placed in URLs).
- `SENTINEL_API_TOKEN` — Shared token required by `ingestor.py` (`X-Sentinel-Token` header) and passed securely by `remote_ops.py` over SSH `stdin` (never in process arguments).
- `VPS_HOST`, `VNC_HOST`, `VNC_PASS` — Server host and optional out-of-band VNC rescue console settings.
- `TRUSTED_IPS` & `WATCHED_DIRECTORIES` — Admin allowlist and FIM directories monitored by `ingestor.py`.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `ALERT_EMAIL` — Outbound alert settings for `dispatcher.py`.

> **Security Note:** Never commit `config.json`, `.env`, `alert_config.json`, or `*.pwd` files. They are excluded via `.gitignore`.

### 3. Run the Desktop Monitor (Windows)

- **CustomTkinter Desktop App:**
  ```bash
  export SENTINEL_API_TOKEN="<same-token-as-vps>"
  python app.py
  ```
- **WebView2 Desktop Wrapper:**
  ```bash
  export MONITOR_BASE_URL="https://monitor.example.com"
  export MONITOR_API_KEY="<optional-api-key>"
  python desktop_app.py
  ```
- **Optional Desktop Shortcut:**
  ```bash
  python create_desktop_shortcut.py
  ```

### 4. Run the Security Sentinel Daemon (Linux VPS)

Deploy `ingestor.py` and `dispatcher.py` on your Linux VPS (with Elasticsearch listening on `127.0.0.1:9200` if using attack indexing) and run via `systemd`:

```bash
export SENTINEL_API_TOKEN="$(openssl rand -hex 32)"
export TRUSTED_IPS="127.0.0.1,::1,<your-admin-ip>"
export WATCHED_DIRECTORIES="/etc/systemd/system,/etc/cron.d,/var/www"
python3 ingestor.py
```

> **Note on Optional Server Components:** `web_index.html` connects to `/api/...` routes served by your web backend/reverse proxy, and the deep hardware breakdown dialog (`resource_inspector_dialog.py`) invokes `/usr/local/bin/server_resource_inspector.py` on the VPS when installed. Core multi-protocol uptime monitoring (`app.py`, `monitor_engine.py`) works standalone out of the box.

---

## Running Tests

Install `pytest` and run syntax checks plus all 6 automated test suites:

```bash
python -m py_compile *.py
python -m pytest -v tests/test_fim.py tests/test_geoip_performance.py tests/test_notifier.py
python -m pytest -v tests/test_gui_alerts.py
python -m pytest -v tests/test_gui_scheduler.py
python -m pytest -v tests/test_polling_and_dialog_guards.py
```

The GUI suites are run in separate invocations so their headless `gui` module stubs do not interfere in `sys.modules`.

| Test File | Coverage |
| --- | --- |
| `tests/test_fim.py` | File Integrity Monitoring baseline reuse, inode migration, atomic-replacement detection, lock hygiene |
| `tests/test_geoip_performance.py` | GeoIP singleflight concurrency, persistent HTTPS reuse, negative cache TTL, batching, zero-GeoIP trusted/kill paths |
| `tests/test_notifier.py` | Toast/audio notifications and uptime engine alerting |
| `tests/test_gui_alerts.py` | Alert handlers, SMS gateway parsing/formatting, remote alert dispatch |
| `tests/test_gui_scheduler.py` | Periodic polling scheduler, in-flight deduplication, timer cleanup |
| `tests/test_polling_and_dialog_guards.py` | UI thread queue, form dirty/focus guards, snapshot-gated rebuilds, async ban/close race guards |

---

## Security & Contributing

- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md) — report privately via GitHub Security Advisories.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands, and security hygiene guidelines.
- **Code of Conduct:** See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## License

MIT License — see [LICENSE](LICENSE).
