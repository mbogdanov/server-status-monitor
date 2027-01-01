<p align="center">
  <img src="./rampart-logo.png" alt="Rampart Logo" width="112" />
</p>

# Rampart — Sales & Security Brief

**One hardened perimeter. Dozens of sovereign workloads. Full-stack visibility.**

![Rampart Defense-in-Depth Architecture Hero](./rampart-hero.jpg)

> This brief presents **Rampart**, a VPS-level hardened multi-service cloud platform and security operations architecture. All sensitive operational identifiers, IPs, credentials, keys, and tokens are omitted so this document is safe to share externally.

---

## Executive Summary & Short Sales Description

**Own your cloud without inheriting hyperscaler sprawl — or sacrificing enterprise-grade defense in depth.**

**Rampart** transforms a single Ubuntu LTS server into a consolidated, zero-trust, multi-service application platform capable of running dozens of HTTPS workloads behind one hardened perimeter. It pairs automatic TLS termination and centralized Single Sign-On with key-only SSH, adaptive intrusion banning, kernel-level auditing, real-time File Integrity Monitoring (FIM), reverse-shell detection, and Elastic-backed SIEM telemetry with instant push alerting.

Built for **lean engineering teams, MSPs, boutique agencies, and security-conscious operators** who want full data sovereignty, predictable flat-rate compute, and live visibility into every request, login, file change, and worker process — without paying six figures for a managed SIEM and IAM suite.

### At a Glance (Reference Production Footprint)
| Metric | Reference Footprint |
| :--- | :--- |
| **Operating System & Kernel** | Ubuntu 24.04.5 LTS · Linux `6.8.0-163-generic` (fallback kernel retained) |
| **Compute Profile** | 8 vCPU · 23 GiB RAM · 290 GB storage (`44%` utilized) |
| **Protected Edge Surface** | 42 domain/subdomain routing blocks · 49 managed TLS certificates |
| **Workloads Hosted** | 21 active Docker containers + 30+ systemd-supervised services |
| **Core Modules** | Rampart Edge · Rampart Gate · Rampart Shield · Rampart Watch · Rampart Lifecycle |
| **Live Threat Mitigation** | 1,773+ active SSH brute-force bans · 24 active mail-auth bans (snapshot) |

---

## Defense-in-Depth Architecture

```mermaid
flowchart TD
    Internet["Public Internet (TLS / HTTP3 QUIC)"] --> Shield["Rampart Shield (UFW Default-Deny Inbound)"]
    Shield --> Edge["Rampart Edge (Caddy 2 Auto-TLS + Headers)"]
    Shield --> Mail["Hardened Mail Stack (Postfix / Dovecot)"]
    Shield --> SSH["Key-Only SSH (Ed25519)"]

    Edge --> Gate["Rampart Gate (Signed-Cookie SSO + RBAC Cache)"]
    Gate --> Apps["Isolated App Workloads (Docker + systemd)"]

    Mesh["Tailscale Overlay Network"] --> Internal["Private Admin & Telemetry Plane"]

    subgraph WatchPlane["Rampart Watch (Detection, Telemetry & Response)"]
        Audit["auditd Kernel Rules"] --> Sentinel["Threat & FIM Daemon"]
        FIM["SHA-256 FIM Baseline"] --> Sentinel
        Watchdogs["SSH Session & Reverse-Shell Watchdogs"] --> Sentinel
        Logs["Edge / Auth / Fail2ban Logs"] --> Sentinel
        Sentinel --> ES["Elasticsearch 8.15 (GeoIP + Retention)"]
        Sentinel --> Push["Real-Time Push & SMTP/SMS Dispatch"]
    end

    Edge -.-> Logs
    SSH -.-> Logs
    Mail -.-> Logs
    Fail2ban["Fail2ban (4 Active Jails)"] -.-> Shield
    Fail2ban -.-> Logs
```

---

## Technical Brief for Security Professionals

### 1. Rampart Edge — TLS & Response Hardening
*Powered by Caddy `v2.11.9`*
- **Automated TLS Everywhere**: Provisions and renews Let's Encrypt certificates automatically across all routing blocks with TLS 1.3 and HTTP/3 (QUIC) support.
- **HTTP Response Hardening**: Enforces HSTS (`Strict-Transport-Security`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Server` banner stripping (`-Server`) on hardened virtual hosts.

### 2. Rampart Gate — Centralized Zero-Trust SSO
*Powered by signed-cookie `forward_auth`*
- **Unified Pre-App Authorization**: Enforces signed-cookie session validation in front of protected route blocks before traffic reaches upstream applications.
- **Low-Latency RBAC & Revocation**: Stale-while-revalidate caching checks user admin, ban, and permission state in the background (~2 ms warm vs. ~20 ms cold), avoiding database stalls at the edge.
- **Sandboxed Execution**: Systemd service hardened with `NoNewPrivileges=true` and `PrivateTmp=true`.

### 3. Rampart Shield — Perimeter, Access & Network Controls
*Powered by UFW, OpenSSH, Fail2ban, and Tailscale `1.106.6`*
- **Key-Only SSH**:
  - `PasswordAuthentication no` and `KbdInteractiveAuthentication no` enforced via top-precedence drop-in (`00-hardening.conf`, overriding cloud-init defaults).
  - `PermitRootLogin prohibit-password` (`without-password`) with `PubkeyAuthentication yes` and rotated Ed25519 keys.
  - Verified directly with `sshd -T` and fresh key-only login tests post-reload and post-reboot.
- **Host Firewall (`ufw`)**: Active stateful packet filtering (44 explicit allow rules, 8 deny rules) keeping internal data stores, brokers, Elasticsearch, and control APIs bound to loopback (`127.0.0.1`) or isolated Docker bridge networks.
- **Adaptive Intrusion Prevention (`fail2ban`)**: 4 active jails covering `sshd`, `dovecot`, `postfix`, and `postfix-sasl` to automatically ban brute-force and credential-stuffing sources.
- **Private Overlay Networking**: Tailscale available for private management access, with explicit UFW inbound deny controls on `tailscale0` as configured.

### 4. Rampart Watch — Detection Engineering, FIM & SIEM
*Implemented in this repository (`ingestor.py`, `dispatcher.py`) alongside `auditd` and Elasticsearch `8.15.0`*
- **File Integrity Monitoring (FIM)**: Maintains a cryptographic SHA-256 baseline with inode-aware reuse and atomic-replacement detection across critical system files and watched directories.
- **Active SSH Session & Intrusion Watchdog**: Tracks live SSH sessions against `TRUSTED_IPS`, terminates unauthorized sessions immediately, and can auto-ban source IPs via Fail2ban.
- **Reverse-Shell & Web-Worker Watchdog**: Correlates container namespace membership, parent-process ancestry, and open network sockets on web workers to flag suspicious shell spawns.
- **Kernel & Perimeter Log Pipeline**: Real-time ingestion of `auditd` (10 active rules), `auth`, Fail2ban, and edge access logs into Elasticsearch with concurrent singleflight **GeoIP/ASN enrichment**, negative-cache TTL, and automated retention management.
- **Hardened Control Plane**: Loopback-only Sentinel JSON API (`127.0.0.1:9201`), constant-time `hmac.compare_digest` verification of `X-Sentinel-Token`, tokens passed via SSH `stdin` (never process args or URLs), and an authenticated single-use loopback proxy in `desktop_app.py` for injecting `X-Monitor-Api-Key`.
- **Real-Time Dispatch**: Instant SMTP email, SMS gateway, Windows toast notifications, and optional self-hosted push alerts, plus forensic bundle capture and emergency host lockdown.

### 5. Rampart Lifecycle — Patch, Runtime & Rollback Operations
*Powered by `unattended-upgrades`, `needrestart`, and verified offline rollback archives*
- **Automated Security Patching**: Continuously installs Ubuntu `noble-security` updates (including `libc6`, `php8.3-fpm`, `perl`, `krb5`, `jq`, `libexpat1`, and `curl`).
- **Rapid CVE Remediation**: Proven response workflow for critical advisories (including PHP `CVE-2026-109618` / `CVE-2026-109619`), kernel upgrades, and `needrestart` validation.
- **Supported Runtime Stack**: Node.js `v24.24.0` LTS (migrated off EOL Node.js 20; supported through April 2028), Docker `29.10.2`, Caddy `v2.11.9`, PHP `8.3.6` (Noble security-patched), and Tailscale `1.106.6`.
- **Rollback-Safe Kernel Retention**: Keeps current (`6.8.0-163-generic`) and fallback (`6.8.0-155-generic`) bootable kernels in GRUB; retired kernels and removed packages are archived offline as exact `.deb` files with SHA-256 verification manifests prior to removal.

---

## Buyer & Compliance Evaluation Checklist

| Security Domain | Current Capability | Notes / Reference |
| :--- | :--- | :--- |
| **Encryption in Transit** | Yes | Let's Encrypt TLS 1.3 + HTTP/3 QUIC; HSTS on hardened routes |
| **Centralized Auth / SSO** | Yes | Rampart Gate signed-cookie `forward_auth` with fast RBAC/ban revocation |
| **MFA / Hardware Keys** | Partial | Delegated to upstream identity/apps where configured; SSH is Ed25519 key-only |
| **Host Firewall** | Yes | UFW active; internal data stores bound to loopback/container networks |
| **Brute-Force Protection** | Yes | Fail2ban active on SSH + Mail (`sshd`, `dovecot`, `postfix`, `postfix-sasl`) |
| **FIM & Anomaly Detection** | Yes | SHA-256 FIM, SSH inode watchdog, reverse-shell worker watchdog |
| **Centralized Logging / SIEM** | Yes | Elasticsearch `8.15.0` with GeoIP enrichment + retention manager |
| **Kernel Auditing** | Yes | `auditd` active (10 rules) |
| **Patch Automation** | Yes | `unattended-upgrades` active; rollback-safe kernel lifecycle |
| **Secret Hygiene** | Partial | Root-only secret files (`0600`) used; external KMS/Vault recommended for multi-tenant teams |
| **High Availability / DR** | Single-Node | Built for consolidated VPS deployments; HA requires multi-node replication |

---

## Transparent Hardening Roadmap (For Enterprise Security Reviews)

1. **Header Standardization Across All Vhosts**: Apply HSTS, `X-Content-Type-Options`, `Referrer-Policy`, and `-Server` uniformly across every Rampart Edge site block (present on 11–14 of 42 blocks in the reference footprint).
2. **Least-Privilege Service Accounts**: Migrate `forward_auth` and sentinel daemons off `User=root` where feasible using narrow Linux capabilities/log groups plus `ProtectSystem=strict` and `ProtectHome=read-only`.
3. **Extended Security Maintenance (`esm-apps`)**: Attach Ubuntu Pro (free up to 5 personal machines, licensed for commercial fleets) to cover Universe/Multiverse packages (e.g., ImageMagick, Redis, `python3-pip`/`wheel`).
4. **Routine Patch Hygiene**: Apply minor security updates via `unattended-upgrades` and schedule controlled reboot windows for `libc6`/kernel updates (`Automatic-Reboot` intentionally disabled to avoid unscheduled downtime).
5. **Multi-Node Resilience & External Backups**: Add automated off-host encrypted backups, tested restore drills, and a secondary failover node for strict SLA or SOC 2 availability targets.
6. **Formal Compliance Controls**: Independent penetration testing, immutable off-host log shipping (WORM), and external secret management (e.g., 1Password / Vault) for regulated environments.

---

## Brand Assets
- **Logo**: `docs/rampart-logo.png` (512×512 PNG)
- **Hero Visual**: `docs/rampart-hero.jpg` (16:9 JPG)
- **Desktop & Tray Icons**: `app_icon.png`, `app_icon.ico`, `icon_green.*`, `icon_yellow.*`, `icon_red.*`
- **Color Palette**: Obsidian Slate `#0B1117` · Titanium Off-White `#F1F5F9` · Gate Teal `#2DD4BF` · Telemetry Ice-Blue `#60A5FA` · Deflected Ping Amber `#F59E0B`
