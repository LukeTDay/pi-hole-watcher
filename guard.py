#!/usr/bin/env python3
"""Independent stop-watchdog for pihole-watch.

Runs from a separate systemd timer and alerts the stored account when
pihole-watch.service is unexpectedly stopped/inactive. It stays quiet during
system shutdown/reboot, boot grace, and an authorized close recorded by
pihole-watch's close feature.
"""
import json
import logging
import os
import smtplib
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
import html as html_lib

STATE_PATH = "/var/lib/pihole-watch/state.json"
INTEGRITY_PATH = "/var/lib/pihole-watch/integrity.json"
CONFIG_PATH = "/etc/pihole-watch/config.json"
GUARD_STATE_PATH = "/var/lib/pihole-watch/guard_state.json"
LOG_PATH = "/var/log/pihole-watch-guard.log"
SERVICE_NAME = "pihole-watch.service"
RECHECK_SECONDS = 10
BOOT_GRACE_SECONDS = 120

log = logging.getLogger("pihole-watch-guard")


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
        ],
    )
    try:
        fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logging.getLogger().addHandler(fh)
        os.chmod(LOG_PATH, 0o600)
    except OSError:
        pass


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_json(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(p) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def systemctl(*args):
    try:
        cp = subprocess.run(
            ["systemctl", "--no-pager", *args],
            capture_output=True, text=True, timeout=8,
        )
        return cp.returncode, (cp.stdout or "").strip()
    except Exception as exc:
        log.warning("systemctl %s failed: %s", " ".join(args), exc)
        return 127, ""


def system_state():
    _, out = systemctl("is-system-running")
    return out.strip().lower()


def system_stopping():
    state = system_state()
    if state in ("stopping", "offline", "maintenance"):
        return True
    for target in ("shutdown.target", "poweroff.target", "reboot.target", "halt.target", "kexec.target"):
        _, out = systemctl("is-active", target)
        if out.strip() == "active":
            return True
    return False


def service_active():
    _, out = systemctl("is-active", SERVICE_NAME)
    return out.strip() == "active"


def service_status_text():
    _, out = systemctl(
        "show", SERVICE_NAME, "--no-pager",
        "--property=ActiveState,SubState,Result,ExecMainStatus,UnitFileState",
    )
    return out.strip() or "unavailable"


def service_invocation_id():
    _, out = systemctl(
        "show", SERVICE_NAME, "--no-pager",
        "--property=InvocationID", "--value",
    )
    return out.strip()


def boot_id():
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def uptime_seconds():
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return BOOT_GRACE_SECONDS


def stored_email_settings():
    integrity = load_json(INTEGRITY_PATH)
    if integrity:
        cfg = integrity.get("email_settings")
        if isinstance(cfg, dict) and cfg:
            trusted = integrity.get("trusted_recipients") or cfg.get("to")
            if isinstance(trusted, str):
                trusted = [trusted]
            out = dict(cfg)
            out["to"] = list(trusted or [])
            return out
    config = load_json(CONFIG_PATH)
    if config and isinstance(config.get("email"), dict):
        return dict(config["email"])
    return None


def build_restarted_alert_body(hostname, now, status_text):
    return (
        "PI-HOLE WATCHDOG RESTARTED ALERT\n"
        "================================\n"
        f"Host: {hostname}\n"
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        "\n"
        "WHAT KIND OF CHANGE HAPPENED\n"
        "  ! The Pi-hole watchdog service was restarted without an approved pause\n"
        "\n"
        "WHAT THIS MEANS\n"
        "  * The watchdog process was closed and a new process started unexpectedly.\n"
        "  * A quick restart could otherwise bypass monitoring; the independent stop-watchdog noticed it.\n"
        "  * This was not a system shutdown/reboot, an authorized close, or a restart during a suspension.\n"
        "  * Check the integrity history and recent changes on the host.\n"
        "\n"
        "TECHNICAL DETAILS\n"
        f"Service: {SERVICE_NAME}\n"
        f"State: {status_text}\n"
    )


def build_stopped_alert_body(hostname, now, status_text):
    return (
        "PI-HOLE WATCHDOG STOPPED ALERT\n"
        "==============================\n"
        f"Host: {hostname}\n"
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        "\n"
        "WHAT KIND OF CHANGE HAPPENED\n"
        "  ! The Pi-hole watchdog program stopped unexpectedly\n"
        "\n"
        "WHAT THIS MEANS\n"
        "  * Monitoring (change alerts, sensitive-block alerts, and integrity protection) is NOT running.\n"
        "  * This did not look like a normal system shutdown or an authorized close.\n"
        "  * The stored account was notified by the independent stop-watchdog.\n"
        "  * Restart it with: sudo systemctl start pihole-watch\n"
        "  * Check status with: sudo systemctl status pihole-watch\n"
        "\n"
        "TECHNICAL DETAILS\n"
        f"Service: {SERVICE_NAME}\n"
        f"State: {status_text}\n"
    )


def _simple_html(body):
    return (
        "<html><body style=\"font-family:Arial,Helvetica,sans-serif;color:#1f2933;\">"
        "<pre style=\"white-space:pre-wrap;font-family:Consolas,Menlo,monospace;\">"
        f"{html_lib.escape(body)}</pre></body></html>"
    )


def send_email(email_cfg, subject, body):
    recipients = email_cfg["to"]
    if isinstance(recipients, str):
        recipients = [recipients]
    msg = EmailMessage()
    msg["From"] = email_cfg["from"]
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()
    msg.set_content(body)
    msg.add_alternative(_simple_html(body), subtype="html")

    host = email_cfg.get("smtp_host", "smtp.gmail.com")
    port = int(email_cfg.get("smtp_port", 587))
    timeout = int(email_cfg.get("timeout", 25))
    ctx = ssl.create_default_context()
    if email_cfg.get("smtp_ssl"):
        server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    try:
        server.ehlo()
        if not email_cfg.get("smtp_ssl"):
            server.starttls(context=ctx)
            server.ehlo()
        server.login(email_cfg["username"], email_cfg["password"])
        server.send_message(msg, from_addr=email_cfg["from"], to_addrs=recipients)
    finally:
        try:
            server.quit()
        except Exception:
            pass


def handle_active(guard_state, state, boot, invocation):
    old_inv = guard_state.get("invocation_id") or ""
    changed = bool(old_inv and invocation and old_inv != invocation)
    authorized = False
    if changed:
        if invocation == state.get("authorized_invocation_id"):
            authorized = True
        elif float(state.get("suspended_until", 0) or 0) > time.time():
            authorized = True
        elif guard_state.get("down_alerted"):
            # A prolonged outage was already alerted; the restore is part of it.
            authorized = True
    if changed and not authorized:
        hostname = socket.gethostname()
        now = datetime.now().astimezone()
        status_text = service_status_text()
        body = build_restarted_alert_body(hostname, now, status_text)
        subject = f"[ALERT] Watchdog restarted unexpectedly ({hostname})"
        email_cfg = stored_email_settings()
        if not email_cfg:
            log.error("Cannot send restart alert: no stored email settings available")
            return 1
        try:
            send_email(email_cfg, subject, body)
        except Exception as exc:
            log.error("Restart alert email failed; will retry: %s: %s", type(exc).__name__, exc)
            return 1
        log.warning("Watchdog restarted unexpectedly; alert sent: %s", subject)

    guard_state["boot_id"] = boot
    guard_state["invocation_id"] = invocation or old_inv
    for key in ("down_since", "down_alerted", "down_alerted_at", "status"):
        guard_state.pop(key, None)
    save_json(GUARD_STATE_PATH, guard_state)
    return 0


def main():
    setup_logging()
    if uptime_seconds() < BOOT_GRACE_SECONDS:
        return 0
    if system_stopping():
        return 0
    state = load_json(STATE_PATH) or {}
    if state.get("closed"):
        return 0
    sys_state = system_state()
    if sys_state in ("starting", "initializing"):
        return 0

    boot = boot_id()
    guard_state = load_json(GUARD_STATE_PATH) or {}
    if guard_state.get("boot_id") and guard_state.get("boot_id") != boot:
        guard_state = {}

    if service_active():
        return handle_active(guard_state, state, boot, service_invocation_id())

    # Brief grace so an intentional quick restart is not reported as an outage.
    if RECHECK_SECONDS > 0:
        time.sleep(RECHECK_SECONDS)
    if system_stopping():
        return 0
    state = load_json(STATE_PATH) or {}
    if state.get("closed"):
        return 0
    sys_state = system_state()
    if sys_state in ("starting", "initializing"):
        return 0
    if service_active():
        return handle_active(guard_state, state, boot, service_invocation_id())

    if float(state.get("restart_authorized_until", 0) or 0) > time.time():
        log.info("Authorized watchdog restart in progress; not alerting")
        return 0

    guard_state["boot_id"] = boot
    inv = service_invocation_id()
    if inv and not guard_state.get("invocation_id"):
        guard_state["invocation_id"] = inv
    now_ts = time.time()
    if not guard_state.get("down_since"):
        guard_state["down_since"] = now_ts
        save_json(GUARD_STATE_PATH, guard_state)
    if guard_state.get("down_alerted"):
        log.info("Watchdog outage already alerted; not repeating")
        return 0

    hostname = socket.gethostname()
    now = datetime.now().astimezone()
    status_text = service_status_text()
    body = build_stopped_alert_body(hostname, now, status_text)
    subject = f"[ALERT] Watchdog stopped unexpectedly ({hostname})"
    email_cfg = stored_email_settings()
    if not email_cfg:
        log.error("Cannot send stopped alert: no stored email settings available")
        return 1
    try:
        send_email(email_cfg, subject, body)
    except Exception as exc:
        log.error("Stopped alert email failed; will retry: %s: %s", type(exc).__name__, exc)
        return 1
    guard_state["down_alerted"] = True
    guard_state["down_alerted_at"] = now_ts
    guard_state["status"] = status_text
    save_json(GUARD_STATE_PATH, guard_state)
    log.warning("Watchdog stopped unexpectedly; alert sent: %s", subject)
    return 0


if __name__ == "__main__":
    sys.exit(main())
