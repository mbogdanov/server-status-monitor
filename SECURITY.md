# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` (latest) | :white_check_mark: |
| `v1.x` | :white_check_mark: |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, report vulnerabilities privately using GitHub Security Advisories:

- **Private Vulnerability Reporting:** [Open a Security Advisory](https://github.com/mbogdanov/server-status-monitor/security/advisories/new)

Include as much of the following as you can:

- A clear description of the issue and affected file(s)/endpoint(s)
- Steps to reproduce or a minimal proof of concept
- Potential impact (e.g., auth bypass, secret exposure, command injection, DoS)
- Suggested remediation, if you have one

### Response Timeline

- **Initial acknowledgment:** within 72 hours
- **Triage & status update:** within 7 days
- **Fix & coordinated disclosure:** as quickly as severity warrants, credited if requested

## Security Architecture & Hardening Notes

This repository implements defense-in-depth controls for self-hosted monitoring and active intrusion response:

- **Loopback-Only Sentinel API:** `ingestor.py` binds its JSON control API to `127.0.0.1:9201` (configurable via `SENTINEL_API_PORT`) and is never intended to be exposed directly to the public internet.
- **Constant-Time Token Authentication:** When `SENTINEL_API_TOKEN` is configured, requests require the `X-Sentinel-Token` header verified via `hmac.compare_digest`.
- **Safe Secret Transport:** `remote_ops.py` passes the Sentinel token and request payload to the VPS over SSH `stdin`, never in process command-line arguments or URLs.
- **Loopback API-Key Proxy:** `desktop_app.py` injects `X-Monitor-Api-Key` via an authenticated single-use loopback proxy rather than embedding credentials in URLs.
- **Local Secret Hygiene:** `.env`, `config.json`, `alert_config.json`, and `*.pwd` files are excluded via `.gitignore`. Always rotate tokens immediately if any secret is accidentally committed.
