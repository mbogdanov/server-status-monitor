"""
Alert & Emergency Lockdown Dispatcher for Linux VPS (vps-node-01).
Dispatches instant email and SMS notifications via authenticated SMTP (Gmail relay).
Executes emergency forensic bundle collection and server shutdown on critical intrusions.
"""

from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
import json
import os
import smtplib
import subprocess
import time

CONFIG_FILE = "/root/elastic-security/alert_config.json"

DEFAULT_CONFIG = {
    "enabled": True,
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_user": "admin@example.com",
    "smtp_pass": "",
    "alert_email": "admin@example.com",
    "sms_gateways": [
        "5550100000@vtext.com",
        "5550100000@mypixmessages.com"
    ],
    "auto_shutdown_on_critical": False,
    "registration_email": "admin@example.com"
}


def load_config() -> dict:
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                for k, v in DEFAULT_CONFIG.items():
                    cfg.setdefault(k, v)
                return cfg
        except Exception as e:
            print(f"Error loading alert_config.json: {e}")
    return DEFAULT_CONFIG.copy()


def save_config(cfg: dict):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        print(f"Error saving alert_config.json: {e}")


def send_email_direct(to_addrs, subject: str, text_content: str, html_content: str = None, is_urgent: bool = False) -> bool:
    cfg = load_config()
    if not cfg.get("enabled"):
        print("Alerting is disabled in config.")
        return False

    smtp_user = cfg.get("smtp_user", "").strip()
    smtp_pass = cfg.get("smtp_pass", "").strip().replace(" ", "")

    if not smtp_pass:
        print("No SMTP App Password configured in alert_config.json yet.")
        return False

    if isinstance(to_addrs, str):
        to_addrs = [to_addrs]

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"Server Security Sentinel <{smtp_user}>"
        msg["To"] = ", ".join(to_addrs)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="example.com")

        if is_urgent:
            msg["X-Priority"] = "1"
            msg["Priority"] = "Urgent"
            msg["Importance"] = "high"

        part_text = MIMEText(text_content, "plain", "utf-8")
        msg.attach(part_text)

        if html_content:
            part_html = MIMEText(html_content, "html", "utf-8")
            msg.attach(part_html)

        server = smtplib.SMTP(cfg.get("smtp_host", "smtp.gmail.com"), cfg.get("smtp_port", 587), timeout=14)
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(smtp_user, smtp_pass)
        server.sendmail(smtp_user, to_addrs, msg.as_string())
        server.quit()
        print(f"Successfully sent alert to {to_addrs}: {subject}")
        return True
    except Exception as e:
        print(f"Error sending email alert: {e}")
        return False


def send_sms(short_message: str) -> bool:
    cfg = load_config()
    sms_destinations = cfg.get("sms_gateways", [])
    if not sms_destinations:
        return False
    return send_email_direct(
        to_addrs=sms_destinations,
        subject="SERVER ALERT",
        text_content=short_message[:300],
        is_urgent=True
    )


def collect_forensic_bundle(alert_doc: dict) -> str:
    """Gathers system forensic evidence to assist with post-incident analysis."""
    lines = []
    lines.append("=" * 60)
    lines.append("🚨 FORENSIC INCIDENT EVIDENCE BUNDLE")
    lines.append(f"Timestamp: {datetime.now(timezone.utc).isoformat()}")
    lines.append("Host: Linux VPS (192.0.2.10 / vps-node-01)")
    lines.append("=" * 60)
    lines.append("\n[1] TRIGGERING ALERT DETAILS:")
    lines.append(json.dumps(alert_doc, indent=2))

    # Active network sockets
    lines.append("\n[2] ACTIVE LISTENING & ESTABLISHED NETWORK SOCKETS:")
    try:
        res = subprocess.run(["ss", "-tulpn"], capture_output=True, text=True, timeout=3)
        lines.append(res.stdout.strip())
        res_est = subprocess.run(["ss", "-tanp", "state", "established"], capture_output=True, text=True, timeout=3)
        lines.append("\nEstablished Connections:")
        lines.append(res_est.stdout.strip())
    except Exception as e:
        lines.append(f"Error collecting sockets: {e}")

    # Logged in users
    lines.append("\n[3] LOGGED IN USERS & SESSIONS:")
    try:
        res = subprocess.run(["w", "-i"], capture_output=True, text=True, timeout=3)
        lines.append(res.stdout.strip())
        res_last = subprocess.run(["last", "-n", "10"], capture_output=True, text=True, timeout=3)
        lines.append("\nRecent Logins:")
        lines.append(res_last.stdout.strip())
    except Exception as e:
        lines.append(f"Error collecting users: {e}")

    # Running processes
    lines.append("\n[4] RUNNING PROCESSES (TOP 40):")
    try:
        res = subprocess.run(["ps", "aux", "--sort=-%cpu"], capture_output=True, text=True, timeout=3)
        lines.append("\n".join(res.stdout.splitlines()[:40]))
    except Exception as e:
        lines.append(f"Error collecting ps: {e}")

    # Recent auth.log
    lines.append("\n[5] RECENT AUTH LOGS (/var/log/auth.log):")
    try:
        res = subprocess.run(["tail", "-n", "60", "/var/log/auth.log"], capture_output=True, text=True, timeout=3)
        lines.append(res.stdout.strip())
    except Exception as e:
        lines.append(f"Error collecting auth.log: {e}")

    # Recent audit.log
    lines.append("\n[6] KERNEL AUDIT TRAIL (/var/log/audit/audit.log):")
    try:
        res = subprocess.run(["tail", "-n", "40", "/var/log/audit/audit.log"], capture_output=True, text=True, timeout=3)
        lines.append(res.stdout.strip())
    except Exception as e:
        lines.append(f"Error collecting audit.log: {e}")

    # Recent caddy access logs
    lines.append("\n[7] RECENT WEB ACCESS LOGS (/var/log/caddy/access.log):")
    try:
        res = subprocess.run(["tail", "-n", "40", "/var/log/caddy/access.log"], capture_output=True, text=True, timeout=3)
        lines.append(res.stdout.strip())
    except Exception as e:
        lines.append(f"Error collecting caddy logs: {e}")

    return "\n".join(lines)


def emergency_lockdown(alert_doc: dict):
    """
    Triggered when a CRITICAL threat occurs.
    Compiles full evidence, sends high-priority Email & SMS, and powers off the server.
    """
    cfg = load_config()
    ev_type = alert_doc.get("event_type", "INTRUSION")
    details = alert_doc.get("details", "")
    target = alert_doc.get("target_path", "")
    ip = alert_doc.get("ip", "")

    print(f"🚨 EMERGENCY LOCKDOWN TRIGGERED by {ev_type} ({target})! Collecting evidence...")

    # 1. Collect full evidence
    bundle_text = collect_forensic_bundle(alert_doc)

    os.makedirs("/root/forensics", exist_ok=True)
    fname = f"/root/forensics/incident_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.txt"
    try:
        with open(fname, "w", encoding="utf-8") as f:
            f.write(bundle_text)
    except Exception:
        pass

    # 2. Send SMS Alert
    sms_msg = (
        f"🚨 CRITICAL INTRUSION ON VPS!\n"
        f"Type: {ev_type}\n"
        f"Target: {target}\n"
        f"IP: {ip}\n"
        f"Action: SERVER SHUTTING DOWN NOW to preserve data. Full forensic logs emailed to admin@example.com."
    )
    send_sms(sms_msg)

    # 3. Send Forensic Email
    subject = f"🚨 EMERGENCY LOCKDOWN: Critical Intrusion Detected on Linux VPS [{ev_type}]"
    html_body = f"""
    <html>
    <body style="font-family: Arial, sans-serif; background-color: #0b1120; color: #f8fafc; padding: 20px;">
        <div style="background-color: #7f1d1d; color: #ffffff; padding: 15px; border-radius: 8px; margin-bottom: 20px;">
            <h2 style="margin: 0;">🚨 EMERGENCY SECURITY LOCKDOWN INITIATED</h2>
            <p style="margin: 5px 0 0 0;">Linux VPS (192.0.2.10 / vps-node-01) has detected a critical compromise and is shutting down to prevent exfiltration or further unauthorized actions.</p>
        </div>

        <div style="background-color: #1e293b; padding: 15px; border-radius: 8px; margin-bottom: 20px;">
            <h3 style="color: #f87171; margin-top: 0;">Incident Summary:</h3>
            <ul>
                <li><strong>Event Type:</strong> {ev_type}</li>
                <li><strong>Target / Path:</strong> {target}</li>
                <li><strong>Actor IP:</strong> {ip}</li>
                <li><strong>Process:</strong> {alert_doc.get('process', 'unknown')}</li>
                <li><strong>Details:</strong> {details}</li>
                <li><strong>Timestamp:</strong> {alert_doc.get('@timestamp', datetime.now(timezone.utc).isoformat())}</li>
            </ul>
        </div>

        <div style="background-color: #1e293b; padding: 15px; border-radius: 8px;">
            <h3 style="color: #38bdf8; margin-top: 0;">Forensic System Bundle (Snapshot at Lockdown):</h3>
            <pre style="background-color: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap;">
{bundle_text}
            </pre>
        </div>
    </body>
    </html>
    """
    send_email_direct(
        to_addrs=cfg.get("alert_email", "admin@example.com"),
        subject=subject,
        text_content=bundle_text,
        html_content=html_body,
        is_urgent=True
    )

    # 4. If auto-shutdown is enabled, give 6 seconds for network sockets to flush, then poweroff!
    if cfg.get("auto_shutdown_on_critical", True):
        print("Flushing buffers and executing poweroff in 6 seconds...")
        time.sleep(6)
        subprocess.run(["sync"])
        subprocess.run(["shutdown", "-h", "now", "EMERGENCY SECURITY INTRUSION LOCKDOWN"])


def send_registration_alert(user_data: dict) -> bool:
    cfg = load_config()
    to_email = cfg.get("registration_email", "admin@example.com")
    gamertag = user_data.get("gamertag", "Unknown")
    real_name = user_data.get("real_name", "Unknown")
    email = user_data.get("email", "Unknown")
    user_id = user_data.get("id", "")
    created_at = user_data.get("created_at", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))

    subject = f"🎮 New User Registered on WebApp: {gamertag} ({real_name})"

    text_body = f"""
New User Registration on WebApp!

Gamertag:   {gamertag}
Real Name:  {real_name}
Email:      {email}
User ID:    #{user_id}
Time:       {created_at} UTC
Website:    https://app1.example.com
"""

    html_body = f"""
    <html>
    <body style="font-family: Arial, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 20px;">
        <div style="background-color: #0284c7; color: #ffffff; padding: 15px; border-radius: 8px; margin-bottom: 20px;">
            <h2 style="margin: 0;">🎮 New Account Registered on WebApp!</h2>
            <p style="margin: 5px 0 0 0;">A new player has joined your website.</p>
        </div>
        <div style="background-color: #1e293b; padding: 18px; border-radius: 8px; border: 1px solid #334155;">
            <table style="width: 100%; border-collapse: collapse; color: #f8fafc; font-size: 14px;">
                <tr style="border-bottom: 1px solid #334155;"><td style="padding: 8px; color: #94a3b8; width: 140px;"><strong>Gamertag:</strong></td><td style="padding: 8px; font-weight: bold; color: #38bdf8;">{gamertag}</td></tr>
                <tr style="border-bottom: 1px solid #334155;"><td style="padding: 8px; color: #94a3b8;"><strong>Real Name:</strong></td><td style="padding: 8px; font-weight: bold;">{real_name}</td></tr>
                <tr style="border-bottom: 1px solid #334155;"><td style="padding: 8px; color: #94a3b8;"><strong>Email Address:</strong></td><td style="padding: 8px;"><a href="mailto:{email}" style="color: #60a5fa;">{email}</a></td></tr>
                <tr style="border-bottom: 1px solid #334155;"><td style="padding: 8px; color: #94a3b8;"><strong>User ID:</strong></td><td style="padding: 8px;">#{user_id}</td></tr>
                <tr><td style="padding: 8px; color: #94a3b8;"><strong>Registration Date:</strong></td><td style="padding: 8px;">{created_at} UTC</td></tr>
            </table>
        </div>
        <p style="margin-top: 20px; font-size: 12px; color: #64748b;">WebApp User Registration Sentinel • Linux VPS</p>
    </body>
    </html>
    """

    return send_email_direct(to_email, subject, text_body, html_body)


def send_initial_registrations_summary(users: list) -> bool:
    cfg = load_config()
    to_email = cfg.get("registration_email", "admin@example.com")
    subject = f"📋 WebApp User Registrations Summary ({len(users)} Total Registered)"

    rows_html = ""
    rows_text = ""
    for u in users:
        rows_text += f"- #{u['id']}: {u['gamertag']} ({u['real_name']}) - {u['email']} (Joined: {u['created_at']})\n"
        rows_html += f"""
        <tr style="border-bottom: 1px solid #334155;">
            <td style="padding: 8px; color: #94a3b8;">#{u['id']}</td>
            <td style="padding: 8px; font-weight: bold; color: #38bdf8;">{u['gamertag']}</td>
            <td style="padding: 8px;">{u['real_name']}</td>
            <td style="padding: 8px;"><a href="mailto:{u['email']}" style="color: #60a5fa;">{u['email']}</a></td>
            <td style="padding: 8px; color: #cbd5e1;">{u['created_at']}</td>
        </tr>
        """

    text_body = f"""
Existing WebApp User Registrations:

{rows_text}
All future registrations will be emailed to you immediately as they occur.
"""

    html_body = f"""
    <html>
    <body style="font-family: Arial, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 20px;">
        <div style="background-color: #1e293b; padding: 15px; border-radius: 8px; margin-bottom: 20px;">
            <h2 style="margin: 0; color: #38bdf8;">📋 WebApp Accounts Registered So Far</h2>
            <p style="margin: 5px 0 0 0; color: #94a3b8;">Here is the complete roster of users registered on your platform.</p>
        </div>
        <table style="width: 100%; border-collapse: collapse; background-color: #1e293b; border-radius: 8px; overflow: hidden; font-size: 13px;">
            <thead style="background-color: #0284c7; color: white;">
                <tr>
                    <th style="padding: 10px; text-align: left;">ID</th>
                    <th style="padding: 10px; text-align: left;">Gamertag</th>
                    <th style="padding: 10px; text-align: left;">Real Name</th>
                    <th style="padding: 10px; text-align: left;">Email</th>
                    <th style="padding: 10px; text-align: left;">Registered Date</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>
        <p style="margin-top: 15px; font-size: 12px; color: #94a3b8;">Going forward, every new registration will trigger an instant notification email.</p>
    </body>
    </html>
    """

    return send_email_direct(to_email, subject, text_body, html_body)


def get_safe_config() -> dict:
    cfg = load_config()
    safe = cfg.copy()
    pw = safe.get("smtp_pass", "")
    safe["has_smtp_pass"] = bool(pw)
    safe["smtp_pass_masked"] = ("•" * 12 + pw[-4:]) if len(pw) >= 4 else ("••••" if pw else "")
    # Do not expose raw password over GET API
    safe.pop("smtp_pass", None)
    return safe


def send_test_alert(test_type: str = "all") -> dict:
    cfg = load_config()
    results = {}
    to_email = cfg.get("alert_email", "admin@example.com")
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if test_type in ("email", "all"):
        subject = "✅ TEST ALERT: Linux VPS Security Sentinel"
        text = (
            f"This is a verification test from your Linux VPS Security Sentinel daemon.\n\n"
            f"Status: Authenticated SMTP relay via Gmail is functional!\n"
            f"Server: Linux VPS (192.0.2.10 / vps-node-01)\n"
            f"Timestamp: {now_str}\n"
        )
        html = f"""
        <html>
        <body style="font-family: Arial, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 20px;">
            <div style="background-color: #166534; color: #ffffff; padding: 15px; border-radius: 8px;">
                <h2 style="margin:0;">✅ Test Alert Successful</h2>
                <p style="margin:5px 0 0 0;">Outbound email dispatch from Linux VPS (192.0.2.10) is operating normally.</p>
            </div>
            <div style="margin-top: 15px; background-color: #1e293b; padding: 15px; border-radius: 8px; border: 1px solid #334155;">
                <p><strong>Recipient:</strong> {to_email}</p>
                <p><strong>Relay:</strong> smtp.gmail.com:587 (TLS)</p>
                <p><strong>Timestamp:</strong> {now_str}</p>
            </div>
        </body>
        </html>
        """
        results["email"] = send_email_direct(to_email, subject, text, html)

    if test_type in ("sms", "all"):
        sms_text = f"✅ TEST SMS from Linux VPS: Alert system connected & operational! ({now_str})"
        results["sms"] = send_sms(sms_text)

    return results

