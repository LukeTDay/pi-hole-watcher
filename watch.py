#!/usr/bin/env python3
"""Pi-hole + NETGEAR router DNS watchdog.

Stdlib only: no Pi-hole scripts/APIs and no OS mail tools are used, so Pi-hole
and OS updates do not remove or replace this monitor. Watches stable user-facing
configuration sources:
  * /etc/pihole/pihole.toml (parsed with tomllib, full semantic diff)
  * /etc/pihole/gravity.db (allow/deny lists, adlists, clients, groups)
  * /etc/pihole/hosts/custom.list, /etc/dnsmasq.d/*.conf, /etc/hosts
  * pihole-FTL service state
  * router WAN DNS settings (NETGEAR web UI, read-only)

Sends one overview email per state change. No repeats while unchanged.
"""
import argparse
import base64
import copy
import getpass
import hashlib
import html as html_lib
import json
import logging
import os
import random
import re
import shutil
import smtplib
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX test environment
    pwd = None

CONFIG_PATH = "/etc/pihole-watch/config.json"
PIHOLE_DIR = Path("/etc/pihole")
PIHOLE_TOML = PIHOLE_DIR / "pihole.toml"
GRAVITY_DB = PIHOLE_DIR / "gravity.db"
FTL_QUERIES_DB = PIHOLE_DIR / "pihole-FTL.db"
CUSTOM_LIST = PIHOLE_DIR / "hosts" / "custom.list"
DNSMASQ_D = Path("/etc/dnsmasq.d")
ETC_HOSTS = Path("/etc/hosts")
DEFAULT_STATE = "/var/lib/pihole-watch/state.json"
DEFAULT_LOG = "/var/log/pihole-watch.log"
INTEGRITY_PATH = "/var/lib/pihole-watch/integrity.json"
CONTROL_DIR = "/var/lib/pihole-watch-control"
SUSPEND_REQUEST_PATH = CONTROL_DIR + "/suspend_request.json"
RESTART_REQUEST_PATH = CONTROL_DIR + "/restart_request.json"
CLOSE_REQUEST_PATH = "/var/lib/pihole-watch/close_request.json"
GUARD_STATE_PATH = "/var/lib/pihole-watch/guard_state.json"
INTEGRITY_INTERVAL = 2.0
MAX_SUSPEND_SECONDS = 3600
RESTART_MIN_PAUSE_SECONDS = 30
RESTART_GRACE_SECONDS = 120
WATCH_SOURCE_PATH = Path(__file__).resolve()
WATCH_SERVICE_PATH = Path("/etc/systemd/system/pihole-watch.service")
GUARD_SOURCE_PATH = Path("/usr/local/lib/pihole-watch/guard.py")
GUARD_SERVICE_PATH = Path("/etc/systemd/system/pihole-watch-guard.service")
GUARD_TIMER_PATH = Path("/etc/systemd/system/pihole-watch-guard.timer")

# Package/Pi-hole update commands (manual or automatic) do not generate alerts.
# Must match mutating commands only: e.g. dpkg --print-foreign-architectures or
# apt list are read-only queries and must NOT suppress alerts.
UPDATE_DIRECT_RE = re.compile(
    r"apt\.systemd\.daily"
    r"|/opt/pihole/update\.sh"
    r"|/opt/pihole/piholeCheckout\.sh"
    r"|(?:^|/)(?:unattended-upgrade|unattended-upgrades|rpi-update|raspi-config|"
    r"needrestart|update-initramfs)(?:\s|$)"
    r"|pihole\s+(?:-up\b|updatePihole|updatecore|updateweb|updatecheckout)",
    re.I,
)
APT_MUTATING_TOKENS = {
    "update", "upgrade", "dist-upgrade", "full-upgrade", "install", "remove",
    "purge", "autoremove", "autoclean", "reinstall", "build-dep",
    "dselect-upgrade", "satisfy", "safe-upgrade",
}
DPKG_MUTATING_TOKENS = {
    "--configure", "--unpack", "--install", "--remove", "--purge",
    "--triggers-only", "--set-selections", "-i", "-r", "-P",
}


def _is_update_command(cmd):
    if not cmd:
        return False
    if UPDATE_DIRECT_RE.search(cmd):
        return True
    toks = cmd.split()
    for i, tok in enumerate(toks):
        low = tok.lower()
        if re.search(r"(?:^|/)(?:apt|apt-get|aptitude)$", low):
            if any(t.lower() in APT_MUTATING_TOKENS for t in toks[i + 1:]):
                return True
        elif re.search(r"(?:^|/)dpkg$", low):
            if any(t in DPKG_MUTATING_TOKENS or t.startswith("--force-") for t in toks[i + 1:]):
                return True
    return False
# Pi-hole's updatechecker and FTL prestart touch /etc/pihole/versions on every
# start/check, so that file is intentionally NOT a marker.
UPDATE_MARKER_FILES = (
    "/var/log/dpkg.log",
    "/var/log/apt/history.log",
    "/var/log/unattended-upgrades/unattended-upgrades.log",
)
UPDATE_MARKER_WINDOW = 300  # seconds after package/update activity
UPDATE_POST_GRACE = 120  # seconds after an observed update process finishes
GRAVITY_CMD_RE = re.compile(
    r"/opt/pihole/gravity\.sh|pihole\s+updateGravity|pihole\s+-g\b", re.I
)

DOMAINLIST_LABELS = {
    0: "allow (exact)",
    1: "deny (exact)",
    2: "allow (regex)",
    3: "deny (regex)",
}

log = logging.getLogger("pihole-watch")


# --------------------------------------------------------------------------
# Configuration / logging / state
# --------------------------------------------------------------------------

def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def setup_logging(log_path=None):
    handlers = [logging.StreamHandler(sys.stdout)]
    if log_path:
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            handlers.append(logging.FileHandler(log_path, encoding="utf-8"))
            os.chmod(log_path, 0o600)
        except OSError:
            pass
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)
            if isinstance(state, dict):
                return state
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        log.warning("Could not read state file %s: %s (starting fresh)", path, exc)
    return {}


def save_state(path, state):
    tmp = path + ".tmp"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# Self-integrity, temporary suspension, and permanent close
# --------------------------------------------------------------------------

class IntegrityReadError(Exception):
    pass


def _sha256_file_digest(path):
    """Return a content digest dict for a file; missing files are recorded explicitly."""
    try:
        h = hashlib.sha256()
        size = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
        return {"sha256": h.hexdigest(), "size": size}
    except FileNotFoundError:
        return {"missing": True}
    except OSError as exc:
        raise IntegrityReadError(f"cannot read {path}: {exc}") from exc


def _sha256_json(data):
    h = hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return {"sha256": h.hexdigest()}


def _integrity_adlists_and_local_files():
    try:
        con = sqlite3.connect(f"file:{GRAVITY_DB}?mode=ro", uri=True, timeout=5)
        try:
            con.execute("PRAGMA busy_timeout=5000")
            rows = con.execute(
                "SELECT id, address, enabled, type, comment FROM adlist ORDER BY id"
            ).fetchall()
            items = []
            local_paths = []
            for aid, address, enabled, typ, comment in rows:
                groups = [
                    int(r[0]) for r in con.execute(
                        "SELECT group_id FROM adlist_by_group WHERE adlist_id=? ORDER BY group_id",
                        (aid,),
                    )
                ]
                items.append([int(aid), address or "", int(enabled), int(typ), comment or "", groups])
                addr = address or ""
                if addr.startswith("file://"):
                    parsed = urllib.parse.urlparse(addr)
                    local_path = urllib.parse.unquote(parsed.path)
                    if re.match(r"^/[A-Za-z]:/", local_path):
                        local_path = local_path[1:]
                    if local_path:
                        local_paths.append(local_path)
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise IntegrityReadError(f"cannot read gravity adlists: {exc}") from exc
    return items, sorted(set(local_paths))


def collect_integrity_snapshot():
    """Hash protected program/config/blocklist data for change detection."""
    snap = {}
    snap["source:watch.py"] = _sha256_file_digest(WATCH_SOURCE_PATH)
    snap["source:guard.py"] = _sha256_file_digest(GUARD_SOURCE_PATH)
    snap["service:pihole-watch.service"] = _sha256_file_digest(WATCH_SERVICE_PATH)
    snap["service:pihole-watch-guard.service"] = _sha256_file_digest(GUARD_SERVICE_PATH)
    snap["service:pihole-watch-guard.timer"] = _sha256_file_digest(GUARD_TIMER_PATH)
    snap["config:/etc/pihole-watch/config.json"] = _sha256_file_digest(Path(CONFIG_PATH))
    adlists, local_paths = _integrity_adlists_and_local_files()
    snap["gravity:adlists"] = _sha256_json(adlists)
    # Generic labels avoid exposing local blocklist filenames in alert emails.
    for idx, local_path in enumerate(local_paths, 1):
        snap[f"local_blocklist:{idx}"] = _sha256_file_digest(Path(local_path))
    return snap


def load_integrity(path=None):
    p = Path(path or INTEGRITY_PATH)
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise IntegrityReadError(f"cannot read integrity baseline {p}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("baseline"), dict):
        raise IntegrityReadError(f"integrity baseline {p} is malformed")
    return data


def save_integrity(data, path=None):
    p = Path(path or INTEGRITY_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(p) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def initialize_integrity(config):
    email_cfg = copy.deepcopy(config.get("email", {}))
    recipients = email_cfg.get("to", [])
    if isinstance(recipients, str):
        recipients = [recipients]
    recipients = [str(r) for r in recipients if str(r).strip()]
    data = {
        "version": 1,
        "created": datetime.now().astimezone().isoformat(timespec="seconds"),
        "trusted_recipients": recipients,
        "email_settings": email_cfg,
        "baseline": collect_integrity_snapshot(),
        "history": [],
    }
    save_integrity(data)
    return data


def _integrity_value_text(value):
    if value is None:
        return "(not present)"
    if isinstance(value, dict):
        if value.get("missing"):
            return "MISSING"
        if value.get("error"):
            return f"ERROR: {value['error']}"
        digest = value.get("sha256", "")
        size = value.get("size")
        if size is not None:
            return f"sha256={digest} size={size}"
        return f"sha256={digest}"
    return str(value)


def _integrity_diff(old, new):
    diffs = []
    for key in sorted(set(old) | set(new)):
        ov = old.get(key)
        nv = new.get(key)
        if ov == nv:
            continue
        if key not in old:
            action = "added"
        elif key not in new:
            action = "removed"
        else:
            action = "changed"
        diffs.append({"key": key, "action": action, "old": ov, "new": nv})
    return diffs


def build_integrity_alert_body(hostname, now, diffs):
    lines = [
        "PI-HOLE WATCHDOG INTEGRITY ALERT",
        "=================================",
        f"Host: {hostname}",
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}",
        "",
        "WHAT KIND OF CHANGE HAPPENED",
    ]
    for d in diffs:
        lines.append(f"  ! Protected item {d['action']}: {d['key']}")
    lines += [
        "",
        "WHAT THIS MEANS",
        "  * A protected watchdog file or configuration changed outside an approved pause.",
        "  * Protected items include the program source, systemd units, email/config file,",
        "    blocklist settings, and local blocklist files.",
        "  * This alert went to the stored integrity account, not necessarily a modified config address.",
        "  * If you did not expect this, inspect the host and the historic hashes below.",
        "",
        "TECHNICAL DETAILS (historic differences)",
    ]
    for d in diffs:
        lines.append(f"{d['key']}: {d['action']}")
        lines.append(f"  old: {_integrity_value_text(d['old'])}")
        lines.append(f"  new: {_integrity_value_text(d['new'])}")
    return "\n".join(lines) + "\n"


def check_integrity(integrity):
    """Compare protected files with the stored baseline.

    Returns True when unchanged or an alert was delivered/recorded; False when an
    alert could not be delivered and should be retried.
    """
    try:
        current = collect_integrity_snapshot()
    except IntegrityReadError as exc:
        log.warning("Integrity snapshot unavailable (will retry): %s", exc)
        return False

    baseline = integrity.get("baseline") or {}
    store_missing = not Path(INTEGRITY_PATH).exists()
    diffs = _integrity_diff(baseline, current)
    if store_missing:
        diffs.insert(0, {
            "key": "integrity:store",
            "action": "removed",
            "old": "present",
            "new": "MISSING",
        })
    if not diffs:
        return True

    hostname = socket.gethostname()
    now = datetime.now().astimezone()
    subject = f"[ALERT] Watchdog protected files changed ({hostname})"
    body = build_integrity_alert_body(hostname, now, diffs)

    email_cfg = copy.deepcopy(integrity.get("email_settings") or {})
    if not email_cfg:
        log.error("Integrity alert cannot be sent: no stored email settings in baseline")
        return False
    trusted = integrity.get("trusted_recipients") or email_cfg.get("to") or []
    if isinstance(trusted, str):
        trusted = [trusted]
    email_cfg["to"] = list(trusted)
    try:
        send_email(email_cfg, subject, body)
    except Exception as exc:
        log.error("Integrity alert email failed (will retry): %s: %s", type(exc).__name__, exc)
        return False

    now_iso = now.isoformat(timespec="seconds")
    history = integrity.setdefault("history", [])
    for d in diffs:
        history.append({
            "time": now_iso,
            "time_unix": time.time(),
            "key": d["key"],
            "action": d["action"],
            "old": d["old"],
            "new": d["new"],
        })
    integrity["history"] = history[-200:]
    integrity["baseline"] = current
    save_integrity(integrity)
    log.warning("Integrity change detected and reported: %s",
                ", ".join(d["key"] for d in diffs))
    return True


def _ensure_integrity(config, state, save):
    """Load baseline, create first one silently, or alert if a baseline vanished."""
    p = Path(INTEGRITY_PATH)
    if p.exists():
        return load_integrity()
    if state.get("integrity_initialized"):
        hostname = socket.gethostname()
        now = datetime.now().astimezone()
        body = (
            "PI-HOLE WATCHDOG INTEGRITY ALERT\n"
            "=================================\n"
            f"Host: {hostname}\n"
            f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n\n"
            "WHAT KIND OF CHANGE HAPPENED\n"
            "  ! The integrity baseline file disappeared or was deleted\n\n"
            "WHAT THIS MEANS\n"
            "  * The watchdog's stored history/baseline at /var/lib/pihole-watch/integrity.json is missing.\n"
            "  * A new baseline is created only after this alert is delivered to the configured account.\n"
            "  * If you did not expect this, inspect the host before trusting future alerts.\n"
        )
        if not _try_send(config, "[ALERT] Watchdog integrity baseline missing", body):
            return None
        integrity = initialize_integrity(config)
        log.warning("Integrity baseline was missing; alerted and created a new baseline")
        return integrity
    integrity = initialize_integrity(config)
    state["integrity_initialized"] = True
    save()
    log.info("Integrity baseline created (protected files recorded; no email sent)")
    return integrity


MAX_CONTROL_REQUEST_BYTES = 16384


def _write_control_request(path, payload):
    p = Path(path)
    if not p.parent.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + p.name + ".", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_control_request(path):
    """Read a control request safely from a group-writable directory."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("request is not a regular file")
        if st.st_size > MAX_CONTROL_REQUEST_BYTES:
            raise ValueError("request file is too large")
        chunks = []
        total = 0
        while total <= MAX_CONTROL_REQUEST_BYTES:
            chunk = os.read(fd, MAX_CONTROL_REQUEST_BYTES - total + 1)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_CONTROL_REQUEST_BYTES:
            raise ValueError("request file is too large")
    finally:
        os.close(fd)
    data = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("request JSON must be an object")
    return data, st


def _request_actor(st, claimed):
    """Use the request file owner for non-root callers so audit names cannot be spoofed."""
    try:
        if st is not None and getattr(st, "st_uid", 0) != 0:
            if pwd is not None:
                try:
                    return pwd.getpwuid(st.st_uid).pw_name[:80]
                except KeyError:
                    pass
            return f"uid:{st.st_uid}"
    except Exception:
        pass
    name = str(claimed or "unknown").replace("\r", " ").replace("\n", " ").strip()[:80]
    return name or "unknown"


def suspend_monitoring(reason, seconds, requested_by=None):
    """Temporarily disable monitoring after emailing the stored account.

    External programs can import this function or run:
      python3 /opt/pihole-watch/watch.py --suspend SECONDS --reason "why"
    The daemon emails the stored integrity account with the reason, pauses
    watching/alerting until the timer expires, then refreshes baselines silently.
    """
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("A non-empty reason is required to suspend monitoring")
    try:
        secs = int(seconds)
    except (TypeError, ValueError) as exc:
        raise ValueError("seconds must be an integer") from exc
    if secs < 1 or secs > MAX_SUSPEND_SECONDS:
        raise ValueError(f"seconds must be between 1 and {MAX_SUSPEND_SECONDS}")
    try:
        requester = requested_by or getpass.getuser()
    except Exception:
        requester = "unknown"
    req = {
        "reason": reason.strip()[:500],
        "seconds": secs,
        "requested_by": requester,
        "requested_at": time.time(),
    }
    _write_control_request(SUSPEND_REQUEST_PATH, req)
    return req


def restart_monitoring(reason="restart requested", seconds=60, requested_by=None):
    """Email the stored account, then restart the watchdog with new code.

    External programs can import this function or run:
      python3 /opt/pihole-watch/watch.py --restart --reason "why"
    The daemon emails the stored account with the reason, pauses monitoring
    around the restart, and exits so systemd restarts it with the updated code.
    Baselines refresh silently when the pause expires.
    """
    reason_text = "restart requested" if reason is None else str(reason).strip()
    if not reason_text:
        reason_text = "restart requested"
    try:
        secs = int(seconds)
    except (TypeError, ValueError) as exc:
        raise ValueError("seconds must be an integer") from exc
    if secs < 1 or secs > MAX_SUSPEND_SECONDS:
        raise ValueError(f"seconds must be between 1 and {MAX_SUSPEND_SECONDS}")
    try:
        requester = requested_by or getpass.getuser()
    except Exception:
        requester = "unknown"
    req = {
        "reason": reason_text[:500],
        "seconds": secs,
        "requested_by": requester,
        "requested_at": time.time(),
    }
    _write_control_request(RESTART_REQUEST_PATH, req)
    return req


def close_monitoring(reason, requested_by=None):
    """Permanently disable the watchdog after emailing the stored account.

    External programs can import this function or run:
      sudo python3 /opt/pihole-watch/watch.py --close --reason "why"
    The daemon emails the stored account, records closed state, and exits cleanly.
    """
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("A non-empty reason is required to close monitoring")
    try:
        requester = requested_by or getpass.getuser()
    except Exception:
        requester = "unknown"
    req = {
        "reason": reason.strip()[:500],
        "requested_by": requester,
        "requested_at": time.time(),
    }
    _write_control_request(CLOSE_REQUEST_PATH, req)
    return req


def _fmt_ts(ts):
    return datetime.fromtimestamp(float(ts)).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def _systemd_invocation_id():
    inv = os.environ.get("INVOCATION_ID", "").strip()
    if inv:
        return inv
    try:
        cp = subprocess.run(
            ["systemctl", "show", "-p", "InvocationID", "--value", "pihole-watch.service"],
            capture_output=True, text=True, timeout=5,
        )
        return (cp.stdout or "").strip()
    except Exception:
        return ""


def _stored_email_settings(integrity, config):
    email_cfg = copy.deepcopy((integrity or {}).get("email_settings") or config.get("email", {}))
    if not email_cfg:
        return None
    trusted = (integrity or {}).get("trusted_recipients")
    if not trusted:
        trusted = email_cfg.get("to") or []
    if isinstance(trusted, str):
        trusted = [trusted]
    email_cfg = copy.deepcopy(email_cfg)
    email_cfg["to"] = list(trusted)
    return email_cfg


def _reject_request_file(path):
    try:
        if path.is_symlink() or not path.is_dir():
            path.unlink()
        else:
            shutil.rmtree(path)
    except OSError:
        pass


def _verify_integrity_before_pause(integrity, action):
    """Detect edits made immediately before a suspend/restart request.

    Without this, a quick edit followed by --suspend/--restart could beat the
    2-second integrity poll and be silently authorized at resume.
    """
    if integrity is None:
        log.error("%s rejected: integrity baseline is unavailable", action)
        return False
    try:
        if not check_integrity(integrity):
            log.error("%s rejected: integrity alert could not be delivered", action)
            return False
    except Exception as exc:
        log.error("%s rejected: integrity check failed: %s", action, exc)
        return False
    return True


def _process_suspend_request(config, state, integrity, save):
    path = Path(SUSPEND_REQUEST_PATH)
    if not path.exists():
        return False
    try:
        req, st = _read_control_request(path)
    except Exception as exc:
        log.warning("Discarding unreadable suspension request: %s", exc)
        _reject_request_file(path)
        return False
    reason = str(req.get("reason", "")).strip()[:500]
    try:
        seconds = int(req.get("seconds", 0))
    except (TypeError, ValueError):
        seconds = 0
    if not reason or seconds < 1 or seconds > MAX_SUSPEND_SECONDS:
        log.warning("Rejected invalid suspension request")
        _reject_request_file(path)
        return False
    requested_by = _request_actor(st, req.get("requested_by"))
    now_ts = time.time()
    old_until = float(state.get("suspended_until", 0) or 0)
    if old_until <= now_ts and not _verify_integrity_before_pause(integrity, "Suspension request"):
        _reject_request_file(path)
        return False
    expires = max(old_until, now_ts + seconds)
    actual_seconds = max(1, int(round(expires - now_ts)))
    hostname = socket.gethostname()
    now = datetime.now().astimezone()
    resume_dt = datetime.fromtimestamp(expires).astimezone()
    body = (
        "WATCHDOG MONITORING PAUSED\n"
        "==========================\n"
        f"Host: {hostname}\n"
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        f"Requested by: {requested_by}\n"
        f"Duration: {actual_seconds} seconds\n"
        f"Resumes: {resume_dt.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        f"Reason: {reason}\n\n"
        "WHAT THIS MEANS\n"
        "  * Monitoring and change/tamper alert emails are paused until the resume time above.\n"
        "  * The pause was requested by an external program/authorized caller with the reason above.\n"
    )
    subject = f"[NOTICE] Watchdog monitoring paused by {requested_by} ({hostname})"
    email_cfg = _stored_email_settings(integrity, config)
    try:
        if not email_cfg:
            raise RuntimeError("no stored email settings")
        send_email(email_cfg, subject, body)
    except Exception as exc:
        log.error("Suspension request rejected; could not email stored account: %s: %s",
                  type(exc).__name__, exc)
        _reject_request_file(path)
        return False
    state["suspended_until"] = expires
    state["suspend_reason"] = reason
    state["suspend_requested_by"] = requested_by
    state["suspend_requested_at"] = now_ts
    save()
    _reject_request_file(path)
    log.info("Monitoring suspended for %d seconds by %s; reason: %s", actual_seconds, requested_by, reason)
    return True


def _process_restart_request(config, state, integrity, save):
    path = Path(RESTART_REQUEST_PATH)
    if not path.exists():
        return False
    try:
        req, st = _read_control_request(path)
    except Exception as exc:
        log.warning("Discarding unreadable restart request: %s", exc)
        _reject_request_file(path)
        return False
    reason = str(req.get("reason", "")).strip()[:500] or "restart requested"
    try:
        seconds = int(req.get("seconds", 60))
    except (TypeError, ValueError):
        seconds = 60
    if seconds < 1 or seconds > MAX_SUSPEND_SECONDS:
        log.warning("Rejected invalid restart request duration")
        _reject_request_file(path)
        return False
    requested_by = _request_actor(st, req.get("requested_by"))
    now_ts = time.time()
    old_until = float(state.get("suspended_until", 0) or 0)
    if old_until <= now_ts and not _verify_integrity_before_pause(integrity, "Restart request"):
        _reject_request_file(path)
        return False
    pause_seconds = max(seconds, RESTART_MIN_PAUSE_SECONDS)
    expires = max(old_until, now_ts + pause_seconds)
    actual_seconds = max(1, int(round(expires - now_ts)))
    hostname = socket.gethostname()
    now = datetime.now().astimezone()
    resume_dt = datetime.fromtimestamp(expires).astimezone()
    body = (
        "WATCHDOG RESTARTING\n"
        "===================\n"
        f"Host: {hostname}\n"
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        f"Requested by: {requested_by}\n"
        f"Reason: {reason}\n"
        f"Pause duration: {actual_seconds} seconds\n"
        f"Resumes: {resume_dt.strftime('%Y-%m-%d %H:%M:%S %Z')}\n\n"
        "WHAT THIS MEANS\n"
        "  * The watchdog is restarting now to apply the new changes.\n"
        "  * Monitoring and change/tamper alert emails are paused while it restarts and until the resume time above.\n"
        "  * Baselines refresh silently when the pause ends.\n"
    )
    subject = f"[NOTICE] Watchdog restarting by {requested_by} ({hostname})"
    email_cfg = _stored_email_settings(integrity, config)
    try:
        if not email_cfg:
            raise RuntimeError("no stored email settings")
        send_email(email_cfg, subject, body)
    except Exception as exc:
        log.error("Restart request rejected; could not email stored account: %s: %s",
                  type(exc).__name__, exc)
        _reject_request_file(path)
        return False

    state["suspended_until"] = expires
    state["suspend_reason"] = reason
    state["suspend_requested_by"] = requested_by
    state["suspend_requested_at"] = now_ts
    state["restart_authorized_until"] = now_ts + RESTART_GRACE_SECONDS
    save()
    _reject_request_file(path)
    log.warning("Watchdog restart requested by %s (email sent); reason: %s; exiting for restart",
                requested_by, reason)
    return True


def _process_close_request(config, state, integrity, save):
    path = Path(CLOSE_REQUEST_PATH)
    if not path.exists():
        return False
    try:
        req, st = _read_control_request(path)
    except Exception as exc:
        log.warning("Discarding unreadable close request: %s", exc)
        _reject_request_file(path)
        return False
    reason = str(req.get("reason", "")).strip()[:500]
    if not reason:
        log.warning("Rejected close request with no reason")
        _reject_request_file(path)
        return False
    requested_by = _request_actor(st, req.get("requested_by"))
    now_ts = time.time()
    hostname = socket.gethostname()
    now = datetime.now().astimezone()
    body = (
        "WATCHDOG CLOSED\n"
        "===============\n"
        f"Host: {hostname}\n"
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        f"Requested by: {requested_by}\n"
        f"Reason: {reason}\n\n"
        "WHAT THIS MEANS\n"
        "  * The Pi-hole watchdog has been closed and will stop monitoring and sending change alerts.\n"
        "  * This is a persistent close; it will stay disabled after reboot until manually re-enabled.\n"
        "  * The independent stop-watchdog will not report this closure because it was authorized with a reason.\n"
    )
    subject = f"[ALERT] Watchdog closed by {requested_by} ({hostname})"
    email_cfg = _stored_email_settings(integrity, config)
    try:
        if not email_cfg:
            raise RuntimeError("no stored email settings")
        send_email(email_cfg, subject, body)
    except Exception as exc:
        log.error("Close request rejected; could not email stored account: %s: %s",
                  type(exc).__name__, exc)
        try:
            path.unlink()
        except OSError:
            pass
        return False
    state["closed"] = True
    state["closed_reason"] = reason
    state["closed_requested_by"] = requested_by
    state["closed_at"] = now_ts
    state.pop("suspended_until", None)
    state.pop("suspend_reason", None)
    state.pop("pending_email", None)
    state.pop("pending_next_try", None)
    save()
    try:
        Path(GUARD_STATE_PATH).unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        pass
    log.warning("Watchdog closed by %s; reason: %s", requested_by, reason)
    return True


def refresh_integrity_after_suspension(config, integrity, reason):
    try:
        current = collect_integrity_snapshot()
    except IntegrityReadError as exc:
        log.warning("Could not refresh integrity baseline after suspension: %s", exc)
        return False
    old = integrity.get("baseline") or {}
    diffs = _integrity_diff(old, current)
    now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    history = integrity.setdefault("history", [])
    for d in diffs:
        history.append({
            "time": now_iso,
            "time_unix": time.time(),
            "key": d["key"],
            "action": f"authorized_suspension_{d['action']}",
            "old": d["old"],
            "new": d["new"],
            "reason": reason,
        })
    integrity["history"] = history[-200:]
    integrity["baseline"] = current
    email_cfg = copy.deepcopy(config.get("email", {}))
    trusted = email_cfg.get("to", [])
    if isinstance(trusted, str):
        trusted = [trusted]
    integrity["email_settings"] = email_cfg
    integrity["trusted_recipients"] = [str(r) for r in trusted if str(r).strip()]
    save_integrity(integrity)
    log.info("Integrity baseline refreshed after suspension (%d authorized change(s))", len(diffs))
    return True


# --------------------------------------------------------------------------
# Pi-hole snapshot
# --------------------------------------------------------------------------

class SnapshotError(Exception):
    pass


def _clean_lines(text):
    lines = []
    for raw in text.splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            lines.append(s)
    return lines


def _jsonable(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    return str(value)


def flatten_mapping(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for key in obj:
            path = f"{prefix}.{key}" if prefix else str(key)
            out.update(flatten_mapping(obj[key], path))
    elif isinstance(obj, list):
        out[prefix] = _jsonable(obj)
    else:
        out[prefix] = _jsonable(obj)
    return out


_ftl_cache = {"ts": 0.0, "value": None}


def ftl_service_state():
    now = time.time()
    if now - _ftl_cache["ts"] < 10 and _ftl_cache["value"] is not None:
        return _ftl_cache["value"]
    try:
        p = subprocess.run(
            ["systemctl", "is-active", "pihole-FTL"],
            capture_output=True, text=True, timeout=10,
        )
        out = (p.stdout or p.stderr or "").strip()
        value = out.splitlines()[0] if out else "unknown"
    except subprocess.TimeoutExpired:
        log.warning("systemctl is-active pihole-FTL timed out; keeping previous state")
        value = _ftl_cache["value"] if _ftl_cache["value"] is not None else "unknown"
    except Exception as exc:
        log.warning("systemctl is-active pihole-FTL failed (%s); keeping previous state", exc)
        value = _ftl_cache["value"] if _ftl_cache["value"] is not None else "unknown"
    _ftl_cache["ts"] = now
    _ftl_cache["value"] = value
    return value


def read_gravity():
    con = sqlite3.connect(
        f"file:{GRAVITY_DB}?mode=ro", uri=True, timeout=5,
    )
    try:
        con.execute("PRAGMA busy_timeout=5000")

        def map_groups(table, id_col):
            out = {}
            try:
                for rid, gid in con.execute(
                    f"SELECT {id_col}, group_id FROM {table} ORDER BY group_id"
                ):
                    out.setdefault(rid, []).append(gid)
            except sqlite3.OperationalError:
                pass
            return out

        dl_groups = map_groups("domainlist_by_group", "domainlist_id")
        ad_groups = map_groups("adlist_by_group", "adlist_id")
        cl_groups = map_groups("client_by_group", "client_id")

        domainlist = []
        for rid, typ, domain, enabled, comment in con.execute(
            "SELECT id, type, domain, enabled, comment FROM domainlist ORDER BY id"
        ):
            domainlist.append({
                "type": int(typ),
                "domain": domain or "",
                "enabled": bool(enabled),
                "comment": comment or "",
                "groups": sorted(dl_groups.get(rid, [])),
            })
        domainlist.sort(key=lambda r: json.dumps(r, sort_keys=True))

        adlist = []
        for rid, address, enabled, typ, comment in con.execute(
            "SELECT id, address, enabled, type, comment FROM adlist ORDER BY id"
        ):
            adlist.append({
                "address": address or "",
                "enabled": bool(enabled),
                "type": int(typ) if typ is not None else 0,
                "comment": comment or "",
                "groups": sorted(ad_groups.get(rid, [])),
            })
        adlist.sort(key=lambda r: json.dumps(r, sort_keys=True))

        clients = []
        for rid, ip, comment in con.execute(
            "SELECT id, ip, comment FROM client ORDER BY id"
        ):
            clients.append({
                "ip": ip or "",
                "comment": comment or "",
                "groups": sorted(cl_groups.get(rid, [])),
            })
        clients.sort(key=lambda r: json.dumps(r, sort_keys=True))

        groups = []
        try:
            for gid, name, enabled in con.execute(
                'SELECT id, name, enabled FROM "group" ORDER BY id'
            ):
                groups.append({
                    "id": int(gid),
                    "name": name or "",
                    "enabled": bool(enabled),
                })
            groups.sort(key=lambda r: json.dumps(r, sort_keys=True))
        except sqlite3.OperationalError:
            pass

        return {
            "domainlist": domainlist,
            "adlist": adlist,
            "clients": clients,
            "groups": groups,
        }
    finally:
        con.close()


def read_pihole_snapshot():
    snap = {}

    # 1. Main configuration, full semantic parse.
    try:
        raw = PIHOLE_TOML.read_bytes()
        parsed = tomllib.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SnapshotError(f"cannot read {PIHOLE_TOML}: {exc}") from exc
    snap["config"] = flatten_mapping(parsed)

    # 2. Allow/deny lists etc.
    try:
        snap["gravity"] = read_gravity()
    except Exception as exc:
        raise SnapshotError(f"cannot read {GRAVITY_DB}: {exc}") from exc

    # 3. Local DNS overrides.
    try:
        snap["custom_list"] = _clean_lines(CUSTOM_LIST.read_text(encoding="utf-8", errors="replace"))
    except FileNotFoundError:
        snap["custom_list"] = []
    except OSError as exc:
        raise SnapshotError(f"cannot read {CUSTOM_LIST}: {exc}") from exc

    # 4. Extra dnsmasq snippets (only content-relevant lines).
    dnsmasq = {}
    try:
        if DNSMASQ_D.is_dir():
            for p in sorted(DNSMASQ_D.glob("*.conf")):
                try:
                    dnsmasq[p.name] = _clean_lines(p.read_text(encoding="utf-8", errors="replace"))
                except OSError as exc:
                    dnsmasq[p.name] = [f"<unreadable: {exc}>"]
    except OSError:
        pass
    snap["dnsmasq_d"] = dnsmasq

    # 5. Hosts file overrides.
    try:
        snap["etc_hosts"] = _clean_lines(ETC_HOSTS.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        snap["etc_hosts"] = []

    # 6. Service health.
    snap["ftl_state"] = ftl_service_state()
    return snap


# --------------------------------------------------------------------------
# Router (NETGEAR BE9300 web UI) read-only monitoring
# --------------------------------------------------------------------------

class RouterError(Exception):
    pass


class RouterBusy(RouterError):
    pass


class RouterParseError(RouterError):
    pass


class RouterClient:
    def __init__(self, cfg, cookie=None):
        self.base = str(cfg["url"]).rstrip("/")
        self.username = cfg["username"]
        self.password = cfg["password"]
        self.cookie = dict(cookie or {})
        self.ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ctx)
        )

    def _open(self, path, data=None, headers=None, timeout=10):
        hdrs = {
            "User-Agent": "Mozilla/5.0 (Pi-hole-Watch)",
            "Accept": "*/*",
        }
        if headers:
            hdrs.update(headers)
        if self.cookie:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookie.items())
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs)
        resp = self.opener.open(req, timeout=timeout)
        for sc in (resp.headers.get_all("Set-Cookie") or []):
            m = re.match(r"\s*([^=;\s]+)=([^;]*)", sc)
            if m:
                self.cookie[m.group(1)] = m.group(2)
        return resp, resp.read().decode("utf-8", errors="replace")

    @staticmethod
    def _encode_password(password):
        first = base64.b64encode(password.encode("utf-8")).decode("ascii")
        chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ="
        wrapped = random.choice(chars) + first + random.choice(chars)
        return base64.b64encode(wrapped.encode("ascii")).decode("ascii")

    def login(self):
        _, html = self._open("/")
        m = re.search(r'var\s+ts\s*=\s*"(\d+)"', html)
        if not m:
            raise RouterParseError("router login page changed: no timestamp found")
        ts = m.group(1)
        data = urllib.parse.urlencode({
            "submit_flag": "admin_login",
            "username": self.username,
            "password": self._encode_password(self.password),
        }).encode()

        # NOTE: router requires the literal space in its query string, encoded.
        _, body = self._open(
            "/apply.cgi?%20timestamp=" + ts,
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": self.base + "/",
            },
        )
        result = body.strip()
        if result == "3":
            raise RouterBusy("another admin session is logged in")
        if result == "5":
            raise RouterError("router rejected the admin login (wrong credentials?)")
        if "jwt_local" not in self.cookie:
            raise RouterError(f"router login produced no session cookie (response {result[:60]!r})")

    def logout(self):
        """Immediately close the router admin session and discard its cookie."""
        if not self.cookie:
            return
        try:
            self._open("/LGO_logout.htm", timeout=8)
        except Exception as exc:
            log.info("Router logout request failed (cookie discarded anyway): %s", exc)
        finally:
            self.cookie.clear()

    def takeover_fetch_dns(self):
        """Force session takeover, read DNS settings; caller must call logout() right away."""
        # Same path as clicking "Yes" on the router's multi_login.html prompt.
        try:
            self._open("/change_user.html")
            self._open("/index.htm")
        except Exception as exc:
            log.info("Router takeover navigation warning: %s", exc)
        try:
            _, html = self._open("/BAS_ether.htm")
            if "ether_get_dns_assign" in html:
                return parse_router_dns(html)
        except Exception as exc:
            log.info("Router takeover page read failed: %s", exc)
        # After accepting takeover, retry a fresh login once.
        self.cookie = {}
        self.login()
        _, html = self._open("/BAS_ether.htm")
        if "ether_get_dns_assign" in html:
            return parse_router_dns(html)
        raise RouterParseError("WAN DNS page not accessible after takeover")

    def fetch_dns(self):
        if not self.cookie:
            self.login()
        last_err = None
        for attempt in range(2):
            try:
                _, html = self._open("/BAS_ether.htm")
            except urllib.error.HTTPError as exc:
                last_err = f"HTTP {exc.code} fetching BAS_ether.htm"
                self.cookie = {}
                if attempt == 0:
                    self.login()
                    continue
                raise RouterError(last_err) from exc
            if "ether_get_dns_assign" in html:
                return parse_router_dns(html)
            last_err = "WAN DNS page returned login page or unexpected layout"
            if attempt == 0:
                self.cookie = {}
                self.login()
        raise RouterParseError(
            f"{last_err}; router firmware may have changed the page format"
        )


def parse_router_dns(html):
    def grab(name):
        m = re.search(
            r'var\s+' + re.escape(name) + r'\s*=\s*["\']([^"\']*)["\']', html
        )
        if not m:
            raise RouterParseError(f"router field {name} not found (firmware changed?)")
        return m.group(1)

    assign = grab("ether_get_dns_assign")
    dns1 = grab("ether_get_dns1")
    dns2 = grab("ether_get_dns2")
    if assign == "0":
        mode = "automatic (ISP DNS)"
    elif assign == "1":
        mode = "custom (static DNS)"
    else:
        mode = f"unknown ({assign})"
    return {
        "wan_dns_mode": mode,
        "wan_dns_mode_raw": assign,
        "wan_dns1": dns1,
        "wan_dns2": dns2,
    }


# --------------------------------------------------------------------------
# Diffing / report composition
# --------------------------------------------------------------------------

def fmt_value(value):
    if value is None:
        return "<absent>"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _row_desc(row, kind):
    if kind == "domainlist":
        label = DOMAINLIST_LABELS.get(row["type"], f"type {row['type']}")
        extra = []
        if not row["enabled"]:
            extra.append("disabled")
        if row["comment"]:
            extra.append(f"comment={row['comment']!r}")
        if row["groups"]:
            extra.append(f"groups={row['groups']}")
        return f"{label}: {row['domain']}" + (f" [{', '.join(extra)}]" if extra else "")
    if kind == "adlist":
        return "blocklist (name withheld)"
    if kind == "clients":
        extra = []
        if row["comment"]:
            extra.append(f"comment={row['comment']!r}")
        if row["groups"]:
            extra.append(f"groups={row['groups']}")
        return f"{row['ip']}" + (f" [{', '.join(extra)}]" if extra else "")
    if kind == "groups":
        return f"group {row['name']} (id {row['id']}, {'enabled' if row['enabled'] else 'disabled'})"
    return json.dumps(row, sort_keys=True)


def _diff_rows(old_rows, new_rows, key_fields):
    def key(row):
        return tuple(row.get(f) for f in key_fields)

    om = {key(r): r for r in old_rows}
    nm = {key(r): r for r in new_rows}
    added = [nm[k] for k in nm if k not in om]
    removed = [om[k] for k in om if k not in nm]
    modified = [(om[k], nm[k]) for k in nm if k in om and om[k] != nm[k]]
    return added, removed, modified


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.168.1.1", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None


def router_dns_servers(router):
    dns1 = router.get("wan_dns1") or "(none)"
    dns2 = router.get("wan_dns2") or ""
    return f"{dns1} / {dns2}" if dns2 else dns1


def router_points_to_pihole(router, pihole_ip):
    if not router or router.get("wan_dns_mode_raw") != "1" or not pihole_ip:
        return False
    return any(
        s and s == pihole_ip
        for s in (router.get("wan_dns1"), router.get("wan_dns2"))
    )


def router_other_dns(router, pihole_ip):
    return [
        s for s in (router.get("wan_dns1"), router.get("wan_dns2"))
        if s and s != pihole_ip
    ]


def humanize_highlights(highlights, pihole_changed, router_changed, new_router=None,
                        pihole_ip=None):
    """Translate technical diff highlights into plain-English change types and meanings."""
    types = []
    meanings = []

    def add(t, m=None):
        if t not in types:
            types.append(t)
        if m and m not in meanings:
            meanings.append(m)

    for h in highlights:
        if h == "pihole-FTL service is active again":
            add("Pi-hole DNS service is working again", "Ad blocking is operational again.")
            continue
        m = re.match(r"^Pi-hole blocking is now (DISABLED|ENABLED)", h)
        if m:
            if m.group(1) == "DISABLED":
                add("Ad blocking was turned OFF",
                    "Pi-hole has stopped blocking ads and trackers for every device on your network. "
                    "Ads and websites that were previously blocked can load again until ad blocking is turned back on.")
            else:
                add("Ad blocking was turned back ON",
                    "Pi-hole is blocking ads and trackers again.")
            continue
        m = re.match(r"^ALLOW rule added: (?:allow \((exact|regex)\) )?(.+)$", h)
        if m:
            kind, domain = m.groups()
            suffix = " (pattern match)" if kind == "regex" else ""
            add(f"A website was ALLOWED through ad blocking: {domain}{suffix}",
                f"{domain} was added to the allow list, so Pi-hole will no longer block it.")
            continue
        m = re.match(r"^ALLOW rule added \(disabled\): (.+)$", h)
        if m:
            add(f"An allow rule was added but left switched OFF: {m.group(1)}",
                f"{m.group(1)} will not be allowed through while this rule is switched off.")
            continue
        m = re.match(r"^Block rule added: (?:deny \((exact|regex)\) )?(.+)$", h)
        if m:
            kind, domain = m.groups()
            add(f"A website was added to the block list: {domain}" + (" (pattern match)" if kind == "regex" else ""),
                f"Pi-hole will now block {domain}.")
            continue
        m = re.match(r"^Allow rule removed: (.+?) \(", h)
        if m:
            add(f"An allow rule was REMOVED: {m.group(1)}",
                f"{m.group(1)} will be blocked again if it appears on a blocklist.")
            continue
        m = re.match(r"^Block rule removed: (.+?) \(", h)
        if m:
            add(f"A blocking rule was removed: {m.group(1)}",
                f"{m.group(1)} will no longer be blocked by this rule.")
            continue
        m = re.match(r"^ALLOW rule enabled: (.+)$", h)
        if m:
            add(f"An allow rule was switched ON: {m.group(1)}",
                f"{m.group(1)} is now allowed through ad blocking.")
            continue
        m = re.match(r"^Allow/deny rule changed: (.+)$", h)
        if m:
            add(f"An allow/block rule was changed: {m.group(1)}",
                f"The allow/block rule for {m.group(1)} was modified; check the technical details below.")
            continue
        if h == "Blocklist DISABLED":
            add("A blocklist was TURNED OFF",
                "A blocklist was disabled. Domains on that list are no longer blocked unless another blocklist covers them. "
                "(Blocklist names are withheld from alert emails.)")
            continue
        if h == "Blocklist removed":
            add("A blocklist was REMOVED",
                "A blocklist was removed. Domains on that list are no longer blocked unless another blocklist covers them. "
                "(Blocklist names are withheld from alert emails.)")
            continue
        if h.startswith("Blocklist added"):
            if "(disabled)" in h:
                add("A blocklist was added but switched OFF",
                    "A new blocklist was installed but is switched off, so it will not block anything until it is turned on. "
                    "(Blocklist names are withheld from alert emails.)")
            else:
                add("A new blocklist was added",
                    "A new blocklist was added and is active, so domains on it will now be blocked. "
                    "(Blocklist names are withheld from alert emails.)")
            continue
        if h == "Blocklist enabled":
            add("A blocklist was turned back ON",
                "A blocklist was enabled again, so domains on it will be blocked. "
                "(Blocklist names are withheld from alert emails.)")
            continue
        if h == "Blocklist changed":
            add("A blocklist setting was changed",
                "A blocklist setting was modified. Blocklist names and comments are withheld from alert emails; "
                "enabled/disabled state and counts are shown below.")
            continue
        m = re.match(r"^Client rule (added|changed|removed): (.+)$", h)
        if m:
            add(f"A device rule was {m.group(1)}: {m.group(2)}",
                "A device's Pi-hole group or rule was changed, so it may follow different ad-blocking rules.")
            continue
        m = re.match(r"^Local DNS entry (added|removed): (.+)$", h)
        if m:
            add(f"A local DNS entry was {m.group(1)}: {m.group(2)}",
                "A custom name-to-address mapping in Pi-hole was changed. This can change where a device or website name points on your network.")
            continue
        m = re.match(r"^dnsmasq config (added|changed|removed): (.+)$", h)
        if m:
            add(f"Extra DNS rule file was {m.group(1)}: {m.group(2)}",
                "A custom DNS rule file was changed in /etc/dnsmasq.d. This can change what Pi-hole blocks or resolves.")
            continue
        m = re.match(r"^/etc/hosts entry (added|removed): (.+)$", h)
        if m:
            add(f"A system hosts entry was {m.group(1)}: {m.group(2)}",
                "A name-to-address mapping in the system hosts file was changed. This can redirect a hostname on this device.")
            continue
        m = re.match(r"^pihole-FTL service is now (.+)$", h)
        if m:
            state = m.group(1)
            if state == "active":
                add("Pi-hole DNS service is working again", "Ad blocking is operational again.")
            else:
                add(f"Pi-hole DNS service is NOT running ({state})",
                    "Pi-hole's DNS service is not running, so ad blocking is not working right now.")
            continue
        m = re.match(r"^Pi-hole setting changed: ([^:]+):", h)
        if m:
            path = m.group(1)
            if path == "dns.upstreams":
                add("Pi-hole's upstream DNS servers were changed",
                    "Pi-hole now asks different DNS servers when it looks up a website. This can change which sites resolve or get blocked.")
            elif path in ("dns.hosts", "dns.cnameRecords", "dns.revServers"):
                add("Local DNS records were changed",
                    "Pi-hole's custom local DNS records were changed, which can change where a name points.")
            elif path in ("misc.dnsmasq_lines", "misc.etc_dnsmasq_d"):
                add("Extra DNS rules were changed",
                    "Custom DNS rules were changed, which can change what Pi-hole blocks or resolves.")
            elif path.startswith("dhcp."):
                add("Pi-hole DHCP settings were changed",
                    "Settings for devices getting their network details from Pi-hole were changed.")
            elif path.startswith("webserver."):
                add("Pi-hole web interface settings were changed",
                    "Settings for the Pi-hole admin web page were changed.")
            else:
                add(f"Pi-hole setting was changed: {path}",
                    "A Pi-hole configuration setting was changed. See the technical details below for the old and new values.")
            continue
        m = re.match(r"^Router WAN DNS mode changed: (.+)$", h)
        if m:
            if new_router is not None and new_router.get("wan_dns_mode_raw") == "0":
                add("Router DNS was set to AUTOMATIC (ISP DNS) — Pi-hole blocking is NOT working",
                    "The router now lets your internet provider choose its DNS server. "
                    "Devices using the router for DNS go straight to your ISP instead of Pi-hole, "
                    "so ads and trackers are NOT being blocked.")
            elif new_router is not None and new_router.get("wan_dns_mode_raw") == "1":
                servers_txt = router_dns_servers(new_router)
                if router_points_to_pihole(new_router, pihole_ip):
                    others = router_other_dns(new_router, pihole_ip)
                    extra = (f" Note: another DNS server ({', '.join(others)}) is also configured; "
                             "if Pi-hole is unavailable, clients may fall back to it." if others else "")
                    add("Router DNS was set to CUSTOM (static DNS) — correctly pointing to Pi-hole",
                        f"The router now uses {servers_txt}. {pihole_ip} is this Pi-hole device, "
                        "so devices using the router for DNS are protected by Pi-hole ad blocking." + extra)
                else:
                    add("Router DNS was set to CUSTOM (static DNS) — NOT pointing to Pi-hole",
                        f"The router now uses {servers_txt}. This does not match this Pi-hole "
                        f"({pihole_ip}), so Pi-hole ad blocking is NOT working for devices using the router.")
            else:
                add("The router's DNS mode was changed",
                    "The router switched how it chooses DNS servers. This can change which DNS server handles your internet traffic.")
            continue
        m = re.match(r"^Router (Primary|Secondary) WAN DNS changed: (.+)$", h)
        if m:
            label = m.group(1).lower()
            if new_router is not None:
                new_val = new_router.get("wan_dns1" if label == "primary" else "wan_dns2")
            else:
                new_val = ""
            if new_val and new_val == pihole_ip:
                add(f"The router's {label} DNS server was changed to Pi-hole ({new_val})",
                    f"The router's {label} DNS now points to this Pi-hole device ({new_val}) — "
                    "correct for Pi-hole ad blocking.")
            elif not new_val:
                if router_points_to_pihole(new_router, pihole_ip):
                    add(f"The router's {label} DNS server was cleared",
                        f"No {label} DNS server is configured on the router; the other DNS server "
                        f"is this Pi-hole ({pihole_ip}), so this is fine.")
                else:
                    add(f"The router's {label} DNS server was cleared",
                        f"No {label} DNS server is configured on the router. "
                        f"Make sure the remaining DNS server points to Pi-hole ({pihole_ip}).")
            else:
                add(f"The router's {label} DNS server was changed: {m.group(2)}",
                    f"The router's {label} DNS server now points to {new_val}, which is NOT this Pi-hole "
                    f"({pihole_ip}). DNS traffic using that server may bypass Pi-hole ad blocking or redirect websites.")
            continue

    if not types:
        if router_changed:
            add("The router's DNS settings were changed",
                "The DNS servers your router uses were changed, which can affect ad blocking and website lookups.")
        elif pihole_changed:
            add("Pi-hole configuration was changed",
                "Pi-hole's settings were modified. See the technical details below.")
    return types, meanings


def compose_report(old_pihole, new_pihole, old_router, new_router, hostname, now,
                   pihole_ip=None):
    """Return (subject, body) or None when nothing changed."""
    highlights = []
    sections = []
    pihole_changed = False
    router_changed = False
    allow_relevant = False
    blocking_old = None
    blocking_new = None

    # ---- Pi-hole config ----
    old_cfg = old_pihole.get("config", {})
    new_cfg = new_pihole.get("config", {})
    blocking_old = old_cfg.get("dns.blocking.active")
    blocking_new = new_cfg.get("dns.blocking.active")
    cfg_lines = []
    for path in sorted(set(old_cfg) | set(new_cfg)):
        ov = old_cfg.get(path)
        nv = new_cfg.get(path)
        if ov == nv:
            continue
        has_o = path in old_cfg
        has_n = path in new_cfg
        cfg_lines.append(
            f"{path}: {fmt_value(ov) if has_o else '<absent>'} -> "
            f"{fmt_value(nv) if has_n else '<absent>'}"
        )
        if path == "dns.blocking.active":
            if nv is False:
                highlights.append("Pi-hole blocking is now DISABLED" + (" (was enabled)" if ov is True else ""))
            elif nv is True:
                highlights.append("Pi-hole blocking is now ENABLED" + (" (was disabled)" if ov is False else ""))
        if path in (
            "dns.upstreams", "dns.hosts", "dns.cnameRecords", "dns.revServers",
            "misc.dnsmasq_lines", "misc.etc_dnsmasq_d", "dns.dnssec",
            "dns.domain", "dhcp.active", "dhcp.router", "webserver.port",
            "webserver.domain", "dns.listeningMode", "dns.port",
        ):
            allow_relevant = True
            highlights.append(f"Pi-hole setting changed: {path}: {fmt_value(ov) if has_o else '<absent>'} -> {fmt_value(nv) if has_n else '<absent>'}")
    if cfg_lines:
        pihole_changed = True
        sections.append(("Pi-hole configuration (pihole.toml)", cfg_lines))

    # ---- Gravity DB ----
    og = old_pihole.get("gravity", {})
    ng = new_pihole.get("gravity", {})
    grav_sections = []

    # domainlist
    added, removed, modified = _diff_rows(
        og.get("domainlist", []), ng.get("domainlist", []), ("type", "domain")
    )
    dl_lines = []
    for row in added:
        dl_lines.append("+ " + _row_desc(row, "domainlist"))
        if row["type"] in (0, 2) and row["enabled"]:
            allow_relevant = True
            highlights.append(f"ALLOW rule added: {DOMAINLIST_LABELS.get(row['type'])} {row['domain']}")
        elif row["type"] in (0, 2):
            highlights.append(f"Allow rule added (disabled): {row['domain']}")
        elif row["type"] in (1, 3) and row["enabled"]:
            highlights.append(f"Block rule added: {DOMAINLIST_LABELS.get(row['type'])} {row['domain']}")
    for row in removed:
        dl_lines.append("- " + _row_desc(row, "domainlist"))
        if row["type"] in (0, 2):
            highlights.append(f"Allow rule removed: {row['domain']} ({DOMAINLIST_LABELS.get(row['type'])})")
            allow_relevant = True
        elif row["type"] in (1, 3):
            highlights.append(f"Block rule removed: {row['domain']} ({DOMAINLIST_LABELS.get(row['type'])})")
    for old_row, new_row in modified:
        dl_lines.append(
            f"~ {old_row['domain']} ({DOMAINLIST_LABELS.get(old_row['type'], old_row['type'])}): "
            f"{_row_desc(old_row, 'domainlist')} -> {_row_desc(new_row, 'domainlist')}"
        )
        if old_row["type"] in (0, 2) and (new_row["enabled"] and not old_row["enabled"]):
            allow_relevant = True
            highlights.append(f"ALLOW rule enabled: {new_row['domain']}")
        if (old_row["enabled"] != new_row["enabled"] and old_row["type"] in (0, 2)
                and new_row["enabled"]):
            allow_relevant = True
        if old_row.get("comment") != new_row.get("comment") or old_row.get("groups") != new_row.get("groups"):
            if old_row["type"] in (0, 2):
                allow_relevant = True
        if new_row["type"] in (0, 2) and new_row["enabled"]:
            allow_relevant = True
        if old_row.get("comment") != new_row.get("comment") or old_row.get("groups") != new_row.get("groups") or old_row.get("enabled") != new_row.get("enabled"):
            highlights.append(f"Allow/deny rule changed: {new_row['domain']}")
    if dl_lines:
        pihole_changed = True
        grav_sections.append(("Domain allow/deny lists (gravity.db)", dl_lines))

    # adlist
    added, removed, modified = _diff_rows(
        og.get("adlist", []), ng.get("adlist", []), ("address",)
    )
    ad_lines = []
    for row in added:
        ad_lines.append("+ blocklist added (" + ("enabled" if row["enabled"] else "disabled") + "; name withheld)")
        highlights.append("Blocklist added" + ("" if row["enabled"] else " (disabled)"))
        # Adding an enabled blocklist tightens filtering; it is not an allow-content change.
    for row in removed:
        ad_lines.append("- blocklist removed (name withheld)")
        highlights.append("Blocklist removed")
        allow_relevant = True
    for old_row, new_row in modified:
        field_changes = []
        if old_row["enabled"] != new_row["enabled"]:
            field_changes.append(f"enabled: {fmt_value(old_row['enabled'])} -> {fmt_value(new_row['enabled'])}")
        if old_row.get("type") != new_row.get("type"):
            field_changes.append(f"type: {fmt_value(old_row.get('type'))} -> {fmt_value(new_row.get('type'))}")
        if old_row.get("comment") != new_row.get("comment"):
            field_changes.append("comment changed")
        if old_row.get("groups") != new_row.get("groups"):
            field_changes.append(f"groups: {fmt_value(old_row.get('groups'))} -> {fmt_value(new_row.get('groups'))}")
        ad_lines.append(
            "~ blocklist changed: " + ("; ".join(field_changes) if field_changes else "settings changed")
            + " (name withheld)"
        )
        if old_row["enabled"] and not new_row["enabled"]:
            highlights.append("Blocklist DISABLED")
            allow_relevant = True
        elif not old_row["enabled"] and new_row["enabled"]:
            highlights.append("Blocklist enabled")
        else:
            highlights.append("Blocklist changed")
    if ad_lines:
        pihole_changed = True
        grav_sections.append(("Blocklist changes (names withheld)", ad_lines))

    # clients / groups
    added, removed, modified = _diff_rows(
        og.get("clients", []), ng.get("clients", []), ("ip",)
    )
    cl_lines = []
    for row in added:
        cl_lines.append("+ " + _row_desc(row, "clients"))
        highlights.append(f"Client rule added: {row['ip']} groups={row['groups']}")
    for row in removed:
        cl_lines.append("- " + _row_desc(row, "clients"))
        highlights.append(f"Client rule removed: {row['ip']}")
    for old_row, new_row in modified:
        cl_lines.append(f"~ {_row_desc(old_row, 'clients')} -> {_row_desc(new_row, 'clients')}")
        highlights.append(f"Client rule changed: {old_row['ip']}")
    if cl_lines:
        pihole_changed = True
        grav_sections.append(("Client rules", cl_lines))

    added, removed, modified = _diff_rows(
        og.get("groups", []), ng.get("groups", []), ("id",)
    )
    gr_lines = []
    for row in added:
        gr_lines.append("+ " + _row_desc(row, "groups"))
    for row in removed:
        gr_lines.append("- " + _row_desc(row, "groups"))
    for old_row, new_row in modified:
        gr_lines.append(f"~ {_row_desc(old_row, 'groups')} -> {_row_desc(new_row, 'groups')}")
    if gr_lines:
        pihole_changed = True
        grav_sections.append(("Groups", gr_lines))
    sections.extend(grav_sections)

    # ---- custom.list ----
    old_cl = old_pihole.get("custom_list", [])
    new_cl = new_pihole.get("custom_list", [])
    cl_lines = []
    for line in new_cl:
        if line not in old_cl:
            cl_lines.append("+ " + line)
            highlights.append(f"Local DNS entry added: {line}")
            allow_relevant = True
    for line in old_cl:
        if line not in new_cl:
            cl_lines.append("- " + line)
            highlights.append(f"Local DNS entry removed: {line}")
    if cl_lines:
        pihole_changed = True
        sections.append(("Local DNS entries (custom.list)", cl_lines))

    # ---- dnsmasq.d ----
    old_dm = old_pihole.get("dnsmasq_d", {})
    new_dm = new_pihole.get("dnsmasq_d", {})
    dm_lines = []
    for name in sorted(set(old_dm) | set(new_dm)):
        ov = old_dm.get(name)
        nv = new_dm.get(name)
        if ov == nv:
            continue
        if ov is None:
            dm_lines.append(f"+ {name}:")
            dm_lines.extend("    " + x for x in nv)
            highlights.append(f"dnsmasq config added: {name}")
            allow_relevant = True
        elif nv is None:
            dm_lines.append(f"- {name}:")
            dm_lines.extend("    " + x for x in ov)
            highlights.append(f"dnsmasq config removed: {name}")
            allow_relevant = True
        else:
            dm_lines.append(f"~ {name}:")
            for x in ov:
                if x not in nv:
                    dm_lines.append(f"    - {x}")
            for x in nv:
                if x not in ov:
                    dm_lines.append(f"    + {x}")
            highlights.append(f"dnsmasq config changed: {name}")
            allow_relevant = True
    if dm_lines:
        pihole_changed = True
        sections.append(("dnsmasq snippets (/etc/dnsmasq.d)", dm_lines))

    # ---- /etc/hosts ----
    old_eh = old_pihole.get("etc_hosts", [])
    new_eh = new_pihole.get("etc_hosts", [])
    eh_lines = []
    for line in new_eh:
        if line not in old_eh:
            eh_lines.append("+ " + line)
            highlights.append(f"/etc/hosts entry added: {line}")
            allow_relevant = True
    for line in old_eh:
        if line not in new_eh:
            eh_lines.append("- " + line)
            highlights.append(f"/etc/hosts entry removed: {line}")
    if eh_lines:
        pihole_changed = True
        sections.append(("/etc/hosts", eh_lines))

    # ---- FTL service state ----
    old_ftl = old_pihole.get("ftl_state", "unknown")
    new_ftl = new_pihole.get("ftl_state", "unknown")
    if old_ftl != new_ftl and "unknown" not in (old_ftl, new_ftl):
        pihole_changed = True
        sections.append(("Pi-hole FTL service", [f"state: {old_ftl} -> {new_ftl}"]))
        if new_ftl != "active":
            highlights.append(f"pihole-FTL service is now {new_ftl}")
        else:
            highlights.append("pihole-FTL service is active again")

    # ---- Router ----
    if old_router is not None and new_router is not None and old_router != new_router:
        rlines = []
        labels = {
            "wan_dns_mode": "WAN DNS mode",
            "wan_dns_mode_raw": "WAN DNS mode (raw)",
            "wan_dns1": "Primary WAN DNS",
            "wan_dns2": "Secondary WAN DNS",
        }
        if old_router.get("wan_dns_mode_raw") != new_router.get("wan_dns_mode_raw"):
            ov = old_router.get("wan_dns_mode")
            nv = new_router.get("wan_dns_mode")
            rlines.append(f"{labels['wan_dns_mode']}: {ov} -> {nv}")
            highlights.append(f"Router WAN DNS mode changed: {ov} -> {nv}")
        for k in ("wan_dns1", "wan_dns2"):
            if old_router.get(k) != new_router.get(k):
                rlines.append(f"{labels[k]}: {old_router.get(k)} -> {new_router.get(k)}")
                highlights.append(f"Router {labels[k]} changed: {old_router.get(k)} -> {new_router.get(k)}")
        if rlines:
            router_changed = True
            sections.append(("Router WAN DNS settings", rlines))

    if not pihole_changed and not router_changed:
        return None

    if pihole_ip is None:
        pihole_ip = get_local_ip() or "this Raspberry Pi"
    router_auto = (
        new_router is not None and new_router.get("wan_dns_mode_raw") == "0"
    )
    router_custom = (
        new_router is not None and new_router.get("wan_dns_mode_raw") == "1"
    )
    router_points = router_points_to_pihole(new_router, pihole_ip)
    router_others = router_other_dns(new_router, pihole_ip) if router_custom else []
    router_misconfigured = router_custom and not router_points
    # ---- Subject / severity ----
    high_severity = (
        blocking_new is False
        or allow_relevant
        or router_changed
        or (new_ftl != "active" and new_ftl != "unknown")
        or router_auto
        or router_misconfigured
    )
    human_types, human_meanings = humanize_highlights(
        highlights, pihole_changed, router_changed, new_router, pihole_ip)
    if router_auto and not any("automatic" in m.lower() for m in human_meanings):
        human_meanings.insert(0,
            "IMPORTANT: The router is using AUTOMATIC ISP DNS, so devices using the router "
            "for DNS bypass Pi-hole. Pi-hole blocking is NOT working until the router's DNS "
            f"server is set to Pi-hole ({pihole_ip}).")
    elif router_misconfigured and not any("does not match" in m.lower() or "do not point" in m.lower()
                                          for m in human_meanings):
        human_meanings.insert(0,
            f"WARNING: The router uses CUSTOM DNS ({router_dns_servers(new_router)}) which does NOT "
            f"point to this Pi-hole ({pihole_ip}). Pi-hole blocking is NOT working for devices using the router.")
    elif router_points:
        if not router_changed:
            human_meanings.insert(0,
                f"Router DNS is correctly pointing to this Pi-hole ({pihole_ip}) — devices using the "
                "router for DNS go through Pi-hole.")
        if router_others and not any("fall back" in m.lower() for m in human_meanings):
            human_meanings.append(
                f"Note: another router DNS server ({', '.join(router_others)}) is also configured; "
                "if Pi-hole is unavailable, devices may fall back to it.")
    parts = []
    pihole_subject_added = False
    if router_auto:
        parts.append("Router DNS automatic - Pi-hole NOT blocking")
    elif router_misconfigured:
        parts.append("Router DNS not Pi-hole - blocking NOT working")
    if blocking_old is True and blocking_new is False:
        parts.append("Ad blocking turned OFF")
        pihole_subject_added = True
    elif blocking_old is False and blocking_new is True:
        parts.append("Ad blocking turned back ON")
        pihole_subject_added = True
    if allow_relevant and blocking_new is not False:
        if any("ALLOWED" in t for t in human_types):
            parts.append("Website allowed through ad blocking")
        elif not pihole_subject_added:
            parts.append("Pi-hole settings changed")
        pihole_subject_added = True
    if pihole_changed and not pihole_subject_added:
        if new_ftl != "active" and new_ftl != "unknown":
            parts.append("Pi-hole service not running")
        elif old_ftl != "unknown" and new_ftl == "active":
            parts.append("Pi-hole service restored")
        else:
            parts.append("Pi-hole settings changed")
    if router_changed:
        if router_points:
            parts.append("Router DNS now points to Pi-hole")
        elif not router_auto and not router_misconfigured:
            parts.append("Router DNS changed")
    if not parts:
        parts.append("change detected")
    tag = "ALERT" if high_severity else "NOTICE"
    severity = "HIGH" if high_severity else "NOTICE"
    subject = f"[{tag}] " + " | ".join(parts[:3]) + f" ({hostname})"

    # ---- Body ----
    lines = []
    if high_severity:
        lines.append("PI-HOLE SECURITY ALERT")
        lines.append("======================")
    else:
        lines.append("PI-HOLE WATCH NOTICE")
        lines.append("====================")
    lines.append(f"Severity: {severity}")
    lines.append(f"Host: {hostname}")
    lines.append(f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    lines.append(f"Ad blocking: {'ON (enabled)' if blocking_new is True else ('OFF (disabled)' if blocking_new is False else fmt_value(blocking_new))}")
    if new_router is not None:
        router_line = (
            f"Router DNS: {new_router.get('wan_dns_mode')} — "
            f"{router_dns_servers(new_router)}"
        )
        if router_auto:
            router_line += "   [WARNING: DNS bypasses Pi-hole - ad blocking NOT working]"
        elif router_points:
            router_line += f"   [OK: points to Pi-hole ({pihole_ip}) - ad blocking working]"
            if router_others:
                router_line += f" (other DNS: {', '.join(router_others)})"
        elif router_misconfigured:
            router_line += f"   [WARNING: does NOT point to Pi-hole ({pihole_ip}) - ad blocking NOT working]"
        lines.append(router_line)
    if router_auto:
        lines.append("")
        lines.append("WARNING: PI-HOLE BLOCKING IS NOT WORKING")
        lines.append("-----------------------------------------")
        lines.append("Your router is using AUTOMATIC (ISP) DNS:")
        lines.append(f"  DNS servers: {router_dns_servers(new_router)}")
        lines.append("Devices that use the router for DNS send their DNS requests to your ISP")
        lines.append("instead of Pi-hole, so ads and trackers are NOT being blocked.")
        lines.append(f"To make Pi-hole blocking work, set the router's DNS servers to {pihole_ip} (Pi-hole).")
        lines.append("")
    elif router_points:
        lines.append("")
        lines.append("ROUTER DNS: CORRECTLY POINTING TO PI-HOLE")
        lines.append("-----------------------------------------")
        lines.append(f"Your router is using CUSTOM DNS: {router_dns_servers(new_router)}")
        lines.append(f"{pihole_ip} is this Pi-hole device.")
        lines.append("Devices that use the router for DNS are protected by Pi-hole ad blocking.")
        if router_others:
            lines.append(f"Note: {', '.join(router_others)} is also configured as a router DNS server;")
            lines.append("if Pi-hole is unavailable, devices may fall back to it.")
        lines.append("")
    elif router_misconfigured:
        lines.append("")
        lines.append("WARNING: PI-HOLE BLOCKING IS NOT WORKING")
        lines.append("-----------------------------------------")
        lines.append("Your router is using CUSTOM DNS servers that do NOT include this Pi-hole:")
        lines.append(f"  Router DNS servers: {router_dns_servers(new_router)}")
        lines.append(f"  This Pi-hole: {pihole_ip}")
        lines.append("Devices that use the router for DNS bypass Pi-hole, so ads and trackers are NOT being blocked.")
        lines.append(f"To make Pi-hole blocking work, set the router's DNS servers to {pihole_ip} (Pi-hole).")
        lines.append("")
    lines.append("WHAT KIND OF CHANGE HAPPENED")
    if human_types:
        for t in human_types[:40]:
            lines.append(f"  ! {t}")
        if len(human_types) > 40:
            lines.append(f"  ! ... and {len(human_types) - 40} more")
    else:
        lines.append("  ! Pi-hole configuration changed (see technical details below)")
    lines.append("")
    lines.append("WHAT THIS MEANS")
    if human_meanings:
        for m in human_meanings[:40]:
            lines.append(f"  * {m}")
        if len(human_meanings) > 40:
            lines.append(f"  * ... and {len(human_meanings) - 40} more")
    else:
        lines.append("  * See the technical details below for what changed.")
    lines.append("")
    enabled_count = len([r for r in ng.get("adlist", []) if r.get("enabled")])
    disabled_count = len([r for r in ng.get("adlist", []) if not r.get("enabled")])
    lines.append(f"CURRENT BLOCKLISTS: {enabled_count} enabled, {disabled_count} disabled")
    lines.append("  (Blocklist names, URLs and comments are withheld from alert emails.)")
    lines.append("")
    lines.append("TECHNICAL DETAILS (for reference)")
    for title, slines in sections:
        lines.append(f"[{title}]")
        for sl in slines[:200]:
            lines.append("  " + sl)
        if len(slines) > 200:
            lines.append(f"  ... {len(slines) - 200} more lines")
        lines.append("")
    lines.append(
        "ACTION: Review the change above. This is a one-time alert for this change; "
        "it will not repeat while the configuration stays the same."
    )
    body = "\n".join(lines) + "\n"
    return subject, body


# --------------------------------------------------------------------------
# Email
# --------------------------------------------------------------------------

def _html_wrap(text):
    return html_lib.escape(str(text)).replace("\n", "<br>")


def render_html(body):
    """Render the plain-text alert body as a clean, inline-styled HTML email."""
    esc = html_lib.escape
    blocks = [b for b in body.strip().split("\n\n") if b.strip()]
    out = [
        '<div style="font-family: Arial, Helvetica, sans-serif; font-size: 15px; '
        'line-height: 1.5; color: #1f2937; max-width: 640px; margin: 0 auto;">'
    ]
    if not blocks:
        out.append('<div style="white-space: pre-wrap;">' + esc(body) + "</div></div>")
        return "\n".join(out)

    # First block: banner + status lines.
    first = blocks.pop(0).splitlines()
    title = first[0].strip()
    is_alert = "ALERT" in title.upper()
    banner_bg = "#b91c1c" if is_alert else "#1d4ed8"
    out.append(
        f'<div style="background:{banner_bg};color:#ffffff;padding:16px 18px;'
        'border-radius:8px;margin-bottom:14px;">'
        f'<div style="font-size:20px;font-weight:bold;letter-spacing:.3px;">{esc(title)}</div>'
        "</div>"
    )
    status_rows = []
    for raw in first[1:]:
        line = raw.strip()
        if not line or set(line) <= {"=", "-"}:
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            key_s = key.strip()
            val_s = val.strip()
            val_color = "#1f2937"
            if key_s.lower() == "ad blocking":
                val_color = "#15803d" if val_s.upper().startswith("ON") else "#b91c1c"
            elif key_s.lower() == "router dns" and "WARNING" in val_s.upper():
                val_color = "#b91c1c"
            status_rows.append(
                '<div style="padding:7px 0;border-bottom:1px solid #e2e8f0;">'
                f'<div style="font-size:11px;letter-spacing:.5px;text-transform:uppercase;color:#64748b;">{esc(key_s)}</div>'
                f'<div style="font-weight:600;color:{val_color};word-break:break-word;">{esc(val_s)}</div>'
                "</div>"
            )
        else:
            status_rows.append(
                f'<div style="padding:4px 0;color:#334155;">{esc(line)}</div>'
            )
    if status_rows:
        out.append(
            '<div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;'
            'padding:10px 14px;margin-bottom:16px;">' + "".join(status_rows) + "</div>"
        )

    for block in blocks:
        lines = block.splitlines()
        head = lines[0].strip()
        rest = lines[1:]
        head_upper = head.upper()

        # Warning / emphasized callout (title followed by dashed underline).
        is_dashed_heading = bool(rest) and rest[0].strip() and set(rest[0].strip()) <= {"-"}
        if head_upper.startswith("WARNING:") or is_dashed_heading:
            content = rest[1:] if is_dashed_heading else rest
            positive = ("CORRECT" in head_upper or "WORKING CORRECTLY" in head_upper)
            if positive:
                box_bg, box_border = "#f0fdf4", "#16a34a"
                head_color, text_color = "#166534", "#14532d"
            else:
                box_bg, box_border = "#fef2f2", "#dc2626"
                head_color, text_color = "#991b1b", "#7f1d1d"
            out.append(
                f'<div style="background:{box_bg};border-left:4px solid {box_border};'
                'border-radius:4px;padding:12px 14px;margin:16px 0;">'
                f'<div style="font-weight:bold;color:{head_color};margin-bottom:6px;">{esc(head)}</div>'
            )
            for line in content:
                if not line.strip():
                    continue
                if line.startswith(" "):
                    out.append(f'<div style="color:{text_color};margin:2px 0 2px 10px;">{esc(line.strip())}</div>')
                else:
                    out.append(f'<div style="color:{text_color};margin:4px 0;">{esc(line)}</div>')
            out.append("</div>")
            continue

        if head_upper.startswith("ACTION:"):
            out.append(
                '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;'
                'padding:10px 12px;margin:16px 0 4px;font-size:13px;color:#475569;">'
                f"{_html_wrap(block)}</div>"
            )
            continue

        if head_upper in ("WHAT KIND OF CHANGE HAPPENED", "WHAT THIS MEANS") or head_upper.startswith("CURRENT BLOCKLISTS"):
            out.append(
                '<h2 style="font-size:13px;letter-spacing:.6px;text-transform:uppercase;'
                'color:#475569;margin:22px 0 8px;">' + esc(head) + "</h2>"
            )
            if head_upper.startswith("CURRENT BLOCKLISTS"):
                for line in rest:
                    if line.strip():
                        out.append(
                            '<div style="margin:4px 0;color:#334155;font-size:13px;">'
                            + esc(line.strip()) + "</div>"
                        )
                continue
            items = []
            notes = []
            for line in rest:
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped[:1] in ("!", "*") and len(stripped) > 1:
                    items.append(stripped[1:].strip())
                else:
                    notes.append(stripped)
            if items:
                out.append('<ul style="margin:6px 0 0;padding-left:20px;">')
                for item in items:
                    out.append(f'<li style="margin:5px 0;color:#1f2937;">{esc(item)}</li>')
                out.append("</ul>")
            for note in notes:
                out.append(f'<div style="margin:5px 0;color:#334155;">{esc(note)}</div>')
            continue

        if head_upper.startswith("TECHNICAL DETAILS"):
            out.append(
                '<h2 style="font-size:13px;letter-spacing:.6px;text-transform:uppercase;'
                'color:#475569;margin:22px 0 8px;">' + esc(head) + "</h2>"
            )
            tech = "\n".join(rest).strip("\n")
            if tech:
                out.append(
                    '<pre style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;'
                    'padding:10px 12px;font-family:Consolas,Menlo,monospace;font-size:12px;'
                    'white-space:pre-wrap;word-break:break-word;color:#334155;margin:0;">'
                    + esc(tech) + "</pre>"
                )
            continue

        # Plain block (e.g. error notification bodies).
        out.append(
            '<div style="margin:12px 0;white-space:pre-wrap;color:#334155;">'
            + esc(block) + "</div>"
        )

    out.append("</div>")
    return "\n".join(out)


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
    try:
        msg.add_alternative(render_html(body), subtype="html")
    except Exception as exc:
        log.warning("Could not build HTML email body; sending plain text only: %s", exc)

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


# --------------------------------------------------------------------------
# State helpers / daemon
# --------------------------------------------------------------------------

def _combine(old_pihole, old_router, new_pihole, new_router, hostname):
    return compose_report(
        old_pihole, new_pihole, old_router, new_router,
        hostname, datetime.now().astimezone(),
    )


def _proc_pids():
    me = {os.getpid(), os.getppid()}
    try:
        pids = [int(x) for x in os.listdir("/proc") if x.isdigit()]
    except OSError:
        pids = []
    return [p for p in pids if p not in me]


def _read_cmdline(pid):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
    except OSError:
        return ""
    if not raw:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()


def _proc_cmdlines():
    return (_read_cmdline(p) for p in _proc_pids())


def _matching_process(regex):
    for cmd in _proc_cmdlines():
        if cmd and regex.search(cmd):
            return cmd
    return None


def _find_update_process():
    for pid in _proc_pids():
        cmd = _read_cmdline(pid)
        if cmd and _is_update_command(cmd):
            return cmd
    return None


def _lock_holder_pid(lock_path):
    """Return PID holding a lock on lock_path, via read-only /proc/locks parse."""
    try:
        st = os.stat(lock_path)
    except OSError:
        return None
    target = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}".lower()
    try:
        f = open("/proc/locks", "r", encoding="utf-8", errors="replace")
    except OSError:
        return None
    with f:
        for line in f:
            toks = line.split()
            idx = None
            for i, tok in enumerate(toks):
                if (len(tok) > 4 and tok.count(":") == 2
                        and tok[0] in "0123456789abcdefABCDEF"
                        and tok.lower() == target):
                    idx = i
                    break
            if idx is None:
                continue
            for j in range(idx - 1, max(-1, idx - 4), -1):
                if toks[j].isdigit():
                    return int(toks[j])
    return None


def update_in_progress():
    """Return a reason string if a package/Pi-hole update is running (manual or automatic).

    Updates (sudo apt update/upgrade/install, sudo pihole -up, ...) are suppressed;
    manual configuration changes (pihole disable/allow, config edits, etc.) are not.
    """
    cmd = _find_update_process()
    if cmd:
        return f"process: {cmd[:110]}"
    for lock_path in (
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/cache/apt/archives/lock",
    ):
        pid = _lock_holder_pid(lock_path)
        if pid is not None:
            return f"lock holder pid {pid}: {lock_path}"
    return None


def gravity_update_running():
    cmd = _matching_process(GRAVITY_CMD_RE)
    return f"process: {cmd[:120]}" if cmd else None


def recent_update_marker():
    now = time.time()
    for path in UPDATE_MARKER_FILES:
        try:
            age = now - os.path.getmtime(path)
        except OSError:
            continue
        if 0 <= age <= UPDATE_MARKER_WINDOW:
            return f"{os.path.basename(path)} changed {int(age)}s ago"
    return None


def maintenance_activity():
    return update_in_progress() or recent_update_marker()


def _read_sqlite_rows(path, query, params=()):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    try:
        con.execute("PRAGMA busy_timeout=5000")
        return con.execute(query, params).fetchall()
    finally:
        con.close()


def _load_adlist_map():
    rows = _read_sqlite_rows(
        GRAVITY_DB,
        "SELECT id, address, enabled, comment FROM adlist ORDER BY id",
    )
    return {
        int(aid): {
            "id": int(aid),
            "address": address or "",
            "enabled": bool(enabled),
            "comment": comment or "",
        }
        for aid, address, enabled, comment in rows
    }


def _sensitive_list_match(adlist_row, rules):
    haystack = f"{adlist_row.get('address', '')} {adlist_row.get('comment', '')}".lower()
    for rule in rules:
        if isinstance(rule, str):
            pat, label = rule, "Sensitive-content blocklist"
        else:
            pat = str(rule.get("match", ""))
            label = rule.get("label") or "Sensitive-content blocklist"
        pat = pat.strip().lower()
        if pat and pat in haystack:
            return label
    return None


def _adlist_id_from_query_list_id(list_id, adlist_map):
    """Map FTL's query list_id to an adlist id.

    Pi-hole FTL v6 stores gravity block source as negative ids: adlist id 1 -> -3,
    adlist id 2 -> -4, etc (two ids are reserved internally).
    """
    if list_id is None:
        return None
    try:
        lid = int(list_id)
    except (TypeError, ValueError):
        return None
    candidates = []
    if lid < -2:
        candidates.append(-lid - 2)
    if lid > 0:
        candidates.append(lid)
    for aid in candidates:
        if aid in adlist_map:
            return aid
    return None


def build_block_alert_body(hostname, now, devices=None):
    devices = sorted({d for d in (devices or []) if d})
    device_line = ", ".join(devices) if devices else "(not reported)"
    return (
        "PI-HOLE BLOCK ALERT\n"
        "===================\n"
        f"Host: {hostname}\n"
        f"Time: {now.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        f"Device: {device_line}\n"
        "\n"
        "WHAT KIND OF CHANGE HAPPENED\n"
        "  ! A potentially suspicious URL was blocked\n"
        "\n"
        "WHAT THIS MEANS\n"
        "  * Pi-hole blocked a request to a potentially suspicious website from a "
        "sensitive-content blocklist. No action is needed.\n"
        "  * The blocked site and blocklist name are intentionally not included in this alert.\n"
    )


def process_block_alerts(config, state, save):
    """Check new Pi-hole queries for blocks sourced from configured sensitive lists.

    Returns True if processed (or nothing to do), False if email delivery failed and
    the batch should be retried later.
    """
    block_cfg = config.get("block_alerts", {})
    if not block_cfg.get("enabled", False):
        return True
    rules = block_cfg.get("sensitive_lists") or []
    recipients = block_cfg.get("recipients") or []
    if isinstance(recipients, str):
        recipients = [recipients]
    if not rules or not recipients:
        return True

    max_row = _read_sqlite_rows(FTL_QUERIES_DB, "SELECT COALESCE(MAX(id), 0) FROM queries")
    max_id = int(max_row[0][0]) if max_row else 0
    if "last_block_query_id" not in state:
        state["last_block_query_id"] = max_id
        save()
        return True
    last_id = int(state.get("last_block_query_id", 0))
    if max_id < last_id:
        # Query database was rotated/cleared; restart from current tail.
        state["last_block_query_id"] = max_id
        state["block_alert_seen"] = {}
        save()
        return True
    if max_id == last_id:
        return True

    rows = _read_sqlite_rows(
        FTL_QUERIES_DB,
        "SELECT id, timestamp, status, list_id, domain, client FROM queries "
        "WHERE id > ? ORDER BY id LIMIT 2000",
        (last_id,),
    )
    if not rows:
        return True
    adlist_map = _load_adlist_map()
    seen = dict(state.get("block_alert_seen") or {})
    dedupe = max(0.0, float(block_cfg.get("dedupe_seconds", 3600)))
    now_ts = time.time()

    matched = []
    for qid, ts, status, list_id, domain, client in rows:
        aid = _adlist_id_from_query_list_id(list_id, adlist_map)
        if aid is None:
            continue
        adlist = adlist_map[aid]
        if not adlist.get("enabled", True):
            continue
        label = _sensitive_list_match(adlist, rules)
        if not label:
            continue
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            continue
        key = hashlib.sha256(domain.encode("utf-8")).hexdigest()
        last_alert = float(seen.get(key, 0))
        if dedupe > 0 and now_ts - last_alert < dedupe:
            continue
        seen[key] = now_ts
        matched.append((domain, label, (client or "").strip()))

    new_last_id = int(rows[-1][0])
    # Bound state size: drop hashes older than 7 days (or 2x dedupe window).
    keep_window = max(dedupe * 2, 7 * 86400 if dedupe < 3 * 86400 else dedupe * 2)
    seen = {k: v for k, v in seen.items() if now_ts - float(v) < keep_window}

    if matched:
        unique_labels = sorted({label for _, label, _ in matched})
        devices = sorted({dev for _, _, dev in matched if dev})
        log.info(
            "Sensitive-content block alert: %d new blocked domain(s) from configured list(s) %s; device(s): %s",
            len(matched), ", ".join(unique_labels), ", ".join(devices) or "(not reported)",
        )
        hostname = socket.gethostname()
        now = datetime.now().astimezone()
        body = build_block_alert_body(hostname, now, devices)
        email_cfg = dict(config["email"])
        email_cfg["to"] = recipients
        subject = f"[ALERT] Potentially suspicious URL blocked ({hostname})"
        try:
            send_email(email_cfg, subject, body)
        except Exception as exc:
            log.error("Sensitive-content block alert email failed: %s: %s", type(exc).__name__, exc)
            return False

    state["last_block_query_id"] = new_last_id
    state["block_alert_seen"] = seen
    save()
    return True


def _try_send(config, subject, body):
    try:
        send_email(config["email"], subject, body)
        return True
    except Exception as exc:
        log.error("Email send failed: %s: %s", type(exc).__name__, exc)
        return False


def _router_check(config, state, save, router_client):
    """Fetch router DNS, update state, and always close the router admin session.

    Failures never email. After `failure_threshold` consecutive failures the
    monitor forces a session takeover (kicking any logged-in admin), reads the
    DNS settings, and immediately logs out again.
    """
    router_cfg = config.get("router", {})

    def _safe_logout():
        if router_client.cookie:
            router_client.logout()

    try:
        snap = router_client.fetch_dns()
        _safe_logout()
        state["router_cookie"] = router_client.cookie
        prev_failures = state.get("router_failures", 0)
        state["router_failures"] = 0
        state.pop("router_failure_alerted", None)
        save()
        if prev_failures:
            log.info("Router DNS check recovered after %d failure(s)", prev_failures)
        return snap, None
    except RouterBusy as exc:
        err = str(exc)
        log.info("Router check skipped (busy): %s", err)
        _safe_logout()
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        log.warning("Router DNS check failed: %s", err)
        _safe_logout()

    state["router_cookie"] = router_client.cookie
    failures = int(state.get("router_failures", 0)) + 1
    state["router_failures"] = failures
    threshold = max(1, int(router_cfg.get("failure_threshold", 3)))

    if failures >= threshold:
        log.warning(
            "Router check failed %d time(s); forcing session takeover to read DNS "
            "settings (no email sent for this)", failures)
        try:
            snap = router_client.takeover_fetch_dns()
        except Exception as exc:
            takeover_err = f"{type(exc).__name__}: {exc}"
            log.warning("Router takeover check failed (no email sent): %s", takeover_err)
            _safe_logout()
            state["router_cookie"] = router_client.cookie
            save()
            return None, f"{err}; takeover failed: {takeover_err}"
        else:
            _safe_logout()
            state["router_cookie"] = router_client.cookie
            state["router_failures"] = 0
            state.pop("router_failure_alerted", None)
            log.info("Router session takeover succeeded: settings read and session closed (no failure email)")
            save()
            return snap, None

    save()
    return None, err


def run_daemon(config):
    state_path = config.get("state_file", DEFAULT_STATE)
    poll_interval = float(config.get("poll_interval", 2))
    debounce = float(config.get("debounce_seconds", 3))
    hostname = socket.gethostname()
    router_cfg = config.get("router", {})
    router_enabled = bool(router_cfg.get("enabled", True))
    router_interval = float(router_cfg.get("interval", 300))
    block_cfg = config.get("block_alerts", {})
    block_alerts_enabled = (
        bool(block_cfg.get("enabled", False))
        and bool(block_cfg.get("recipients"))
        and bool(block_cfg.get("sensitive_lists"))
    )
    block_poll_interval = max(1.0, float(block_cfg.get("poll_seconds", 2)))

    state = load_state(state_path)

    def save():
        try:
            save_state(state_path, state)
        except Exception as exc:
            log.error("Could not save state: %s", exc)

    if state.get("closed"):
        log.info("Watchdog is closed (%s); staying disabled",
                 state.get("closed_reason", "no reason recorded"))
        return

    suspended_now = float(state.get("suspended_until", 0) or 0) > time.time()
    restart_marker = state.pop("restart_authorized_until", None)
    if suspended_now or restart_marker is not None:
        inv = _systemd_invocation_id()
        if inv:
            state["authorized_invocation_id"] = inv
            log.info("Restart during suspension recorded as authorized (invocation %s)", inv[:12])
        if restart_marker is not None:
            log.info("Authorized restart completed; new code is running")
        if inv or restart_marker is not None:
            save()

    integrity = None
    try:
        integrity = _ensure_integrity(config, state, save)
    except Exception as exc:
        log.error("Could not load/create integrity baseline: %s", exc)
    if integrity is not None:
        suspended_until = float(state.get("suspended_until", 0) or 0)
        if time.time() < suspended_until:
            log.info("Suspension active until %s; skipping startup integrity check",
                     _fmt_ts(suspended_until))
        else:
            try:
                if not check_integrity(integrity):
                    log.warning("Startup integrity alert not delivered; will retry")
            except Exception as exc:
                log.warning("Startup integrity check failed: %s", exc)

    router_client = RouterClient(router_cfg, state.get("router_cookie", {})) if router_enabled else None

    # Initial Pi-hole snapshot with a few retries.
    initial = None
    for attempt in range(5):
        try:
            initial = read_pihole_snapshot()
            break
        except Exception as exc:
            log.warning("Initial Pi-hole snapshot failed (%d/5): %s", attempt + 1, exc)
            time.sleep(2)
    if initial is None:
        log.error("Cannot take initial Pi-hole snapshot; will keep retrying")

    if initial is not None and "base_pihole" not in state:
        state["base_pihole"] = initial
        log.info("Baseline Pi-hole snapshot saved (no email sent)")
        save()
    if "base_router" not in state:
        state["base_router"] = None

    router_current = state.get("base_router")
    next_router = time.time()  # check immediately at startup
    next_pihole = time.time()
    next_integrity = time.time() + INTEGRITY_INTERVAL
    next_block_check = time.time() + block_poll_interval
    flush_at = None
    maintenance_active = False
    maintenance_grace_until = 0.0

    log.info("Daemon started (poll=%ss, debounce=%ss, router=%s, router_interval=%ss)",
             poll_interval, debounce, "enabled" if router_enabled else "disabled", router_interval)

    pihole_error_streak = 0
    last_error_log = 0.0

    while True:
        now = time.time()

        suspended_until = float(state.get("suspended_until", 0) or 0)
        if suspended_until and now >= suspended_until:
            suspend_reason = state.get("suspend_reason", "")
            log.info("Monitoring suspension ended; refreshing baselines silently")
            if integrity is not None:
                try:
                    refresh_integrity_after_suspension(config, integrity, suspend_reason)
                except Exception as exc:
                    log.warning("Post-suspension integrity baseline refresh failed: %s", exc)
            try:
                state["base_pihole"] = read_pihole_snapshot()
                pihole_error_streak = 0
            except Exception as exc:
                log.warning("Post-suspension Pi-hole baseline refresh failed: %s", exc)
            if router_enabled and router_client is not None:
                try:
                    fresh_router = router_client.fetch_dns()
                    router_client.logout()
                    router_current = fresh_router
                    state["base_router"] = fresh_router
                    state["router_cookie"] = router_client.cookie
                    state["router_failures"] = 0
                    state.pop("router_failure_alerted", None)
                except Exception as exc:
                    if router_client.cookie:
                        router_client.logout()
                    state["router_cookie"] = router_client.cookie
                    log.warning("Post-suspension router baseline refresh failed: %s", exc)
            for key in (
                "suspended_until", "suspend_reason", "suspend_requested_by",
                "suspend_requested_at", "pending_email", "pending_next_try",
            ):
                state.pop(key, None)
            flush_at = None
            maintenance_active = False
            next_router = now
            next_pihole = now
            next_integrity = now
            save()
            continue

        # Control requests are honored even while suspended or during maintenance.
        if _process_close_request(config, state, integrity, save):
            log.info("Watchdog closed; exiting cleanly")
            return
        if _process_restart_request(config, state, integrity, save):
            log.info("Watchdog restart requested; exiting for systemd restart")
            return "restart"
        _process_suspend_request(config, state, integrity, save)

        suspended_until = float(state.get("suspended_until", 0) or 0)
        if suspended_until and now < suspended_until:
            time.sleep(0.5)
            continue

        # Self-integrity: detect protected file/config/blocklist changes.
        if now >= next_integrity:
            next_integrity = now + INTEGRITY_INTERVAL
            if integrity is None:
                try:
                    integrity = _ensure_integrity(config, state, save)
                    if integrity is None:
                        log.warning("Integrity baseline still unavailable; will retry")
                        next_integrity = now + 60
                    else:
                        log.info("Integrity baseline loaded")
                        next_integrity = now + 1
                except Exception as exc:
                    log.warning("Integrity baseline unavailable: %s", exc)
                    next_integrity = now + 10
            else:
                try:
                    if not check_integrity(integrity):
                        next_integrity = now + 60
                except Exception as exc:
                    log.warning("Integrity check failed: %s", exc)
                    next_integrity = now + 10

        # 0. Suppress alerts during/after automatic updates (apt/dpkg/unattended-upgrades,
        #    Pi-hole updater). Baseline is refreshed silently once activity ends.
        maint_reason = maintenance_activity()
        if maint_reason:
            maintenance_grace_until = now + UPDATE_POST_GRACE
            if not maintenance_active:
                log.info("Update activity detected (%s); suppressing alerts", maint_reason)
                maintenance_active = True
                flush_at = None
        elif maintenance_active and now >= maintenance_grace_until:
            try:
                fresh = read_pihole_snapshot()
            except Exception as exc:
                log.warning("Post-update baseline refresh failed, keeping suppression: %s", exc)
            else:
                old_blocking = (state.get("base_pihole") or {}).get("config", {}).get("dns.blocking.active")
                new_blocking = fresh.get("config", {}).get("dns.blocking.active")
                state["base_pihole"] = fresh
                maintenance_active = False
                log.info(
                    "Update finished; Pi-hole baseline refreshed silently "
                    "(blocking %s -> %s; no alert)",
                    old_blocking, new_blocking,
                )
                save()
                if (router_enabled and state.get("base_router") is not None
                        and router_current is not None
                        and router_current != state.get("base_router")
                        and not state.get("pending_email")):
                    flush_at = now + debounce

        # 1. Retry pending email (persisted across restarts).
        pending = state.get("pending_email")
        if pending and now >= float(state.get("pending_next_try", 0)):
            if _try_send(config, pending["subject"], pending["body"]):
                state["base_pihole"] = pending["base_pihole"]
                state["base_router"] = pending["base_router"]
                state.pop("pending_email", None)
                state.pop("pending_next_try", None)
                log.info("Pending alert email sent: %s", pending["subject"])
                save()
                # Keep router_current as the newest fetched snapshot. If the router
                # changed again while the previous email was queued, notify soon.
                if (not maintenance_active
                        and state.get("base_router") is not None
                        and router_current is not None
                        and router_current != state.get("base_router")
                        and flush_at is None):
                    flush_at = now + debounce
            else:
                state["pending_next_try"] = now + 60
                save()

        # 2. Periodic Pi-hole snapshot.
        if not maintenance_active and now >= next_pihole:
            next_pihole = now + poll_interval
            try:
                snap = read_pihole_snapshot()
                if pihole_error_streak:
                    log.info("Pi-hole snapshot recovered after %d error(s)", pihole_error_streak)
                pihole_error_streak = 0
                if state.get("pihole_error_alerted"):
                    state["pihole_error_alerted"] = False
                    save()
                if snapshot_differs(state.get("base_pihole"), snap) and flush_at is None and not state.get("pending_email"):
                    flush_at = now + debounce
            except Exception as exc:
                if gravity_update_running():
                    # Gravity swaps gravity.db while rebuilding lists; reads can fail
                    # briefly. Do not treat that as a monitor error or alert.
                    if now - last_error_log > 60:
                        log.info("Pi-hole snapshot temporarily unavailable during gravity update: %s", exc)
                        last_error_log = now
                else:
                    pihole_error_streak += 1
                    if now - last_error_log > 60:
                        log.warning("Pi-hole snapshot error (%d): %s", pihole_error_streak, exc)
                        last_error_log = now
                    if pihole_error_streak >= 5 and not state.get("pihole_error_alerted") and not maintenance_activity():
                        body = (
                            "Pi-hole Watch — cannot read Pi-hole configuration\n"
                            f"Host: {hostname}\n"
                            f"Time: {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
                            f"Error: {exc}\n\n"
                            "The monitor could not read the Pi-hole configuration files for "
                            f"{pihole_error_streak} consecutive checks. This may be a permission "
                            "issue, a broken install, or a config format change after an update. "
                            "You will not receive this warning again until it recovers."
                        )
                        if _try_send(config, "[ALERT] Cannot read Pi-hole configuration", body):
                            state["pihole_error_alerted"] = True
                            save()

        # 3. Router check (own interval).
        if router_enabled and router_client is not None and now >= next_router:
            next_router = now + router_interval
            rs, err = _router_check(config, state, save, router_client)
            if rs is not None:
                if state.get("base_router") is None:
                    state["base_router"] = rs
                    router_current = rs
                    log.info("Baseline router snapshot saved: %s", rs)
                    save()
                else:
                    router_current = rs
                    if (router_current != state.get("base_router") and not maintenance_active
                            and flush_at is None and not state.get("pending_email")):
                        flush_at = now + debounce

        # 3b. Sensitive-content block alerts from configured local blocklists.
        if block_alerts_enabled and now >= next_block_check:
            next_block_check = now + block_poll_interval
            try:
                ok = process_block_alerts(config, state, save)
                if not ok:
                    next_block_check = now + 60
                    log.warning("Sensitive-content block alert deferred; retrying in 60s")
            except Exception as exc:
                log.warning("Sensitive-content block alert check failed: %s", exc)
                next_block_check = now + 10

        # 4. Debounced settle + one email per change.
        if not maintenance_active and flush_at is not None and now >= flush_at:
            flush_at = None
            if state.get("pending_email"):
                continue
            try:
                settled_pihole = read_pihole_snapshot()
            except Exception as exc:
                log.warning("Settle snapshot failed, retrying later: %s", exc)
                flush_at = now + 5
                continue
            base_pihole = state.get("base_pihole")
            if base_pihole is None:
                state["base_pihole"] = settled_pihole
                save()
                continue

            # Refresh router state right before composing so an alert triggered by a
            # Pi-hole change never carries a stale router DNS snapshot.
            if router_enabled and router_client is not None:
                try:
                    fresh_router = router_client.fetch_dns()
                    router_client.logout()
                    state["router_cookie"] = router_client.cookie
                    if state.get("base_router") is None:
                        state["base_router"] = fresh_router
                    router_current = fresh_router
                    state["router_failures"] = 0
                    state.pop("router_failure_alerted", None)
                    save()
                except Exception as exc:
                    if router_client.cookie:
                        router_client.logout()
                    state["router_cookie"] = router_client.cookie
                    log.info("Router refresh before alert failed (using last known state): %s", exc)
                    save()

            if snapshot_differs(base_pihole, settled_pihole) or (
                state.get("base_router") is not None
                and router_current is not None
                and state.get("base_router") != router_current
            ):
                report = _combine(
                    base_pihole, state.get("base_router"),
                    settled_pihole, router_current, hostname,
                )
                if report:
                    subject, body = report
                    if _try_send(config, subject, body):
                        state["base_pihole"] = settled_pihole
                        state["base_router"] = router_current
                        log.info("Alert email sent: %s", subject)
                        save()
                    else:
                        state["pending_email"] = {
                            "subject": subject,
                            "body": body,
                            "base_pihole": settled_pihole,
                            "base_router": router_current,
                        }
                        state["pending_next_try"] = time.time() + 60
                        save()
                else:
                    # Only non-alerting differences (e.g. transient unknown FTL state):
                    # refresh the baseline silently so we do not loop on them.
                    state["base_pihole"] = settled_pihole
                    state["base_router"] = router_current
                    save()

        time.sleep(0.5)


def snapshot_differs(a, b):
    return a != b


# --------------------------------------------------------------------------
# CLI helpers
# --------------------------------------------------------------------------

def overview_text(pihole, router):
    cfg = pihole.get("config", {})
    blocking = cfg.get("dns.blocking.active")
    upstreams = cfg.get("dns.upstreams")
    grav = pihole.get("gravity", {})
    adlists = grav.get("adlist", [])
    enabled_count = len([r for r in adlists if r.get("enabled")])
    disabled_count = len([r for r in adlists if not r.get("enabled")])
    lines = [
        f"Pi-hole blocking: {'ENABLED' if blocking is True else ('DISABLED' if blocking is False else fmt_value(blocking))}",
        f"DNS upstreams: {fmt_value(upstreams)}",
        f"Allow/deny rules: {len(grav.get('domainlist', []))}",
        f"Enabled blocklists: {enabled_count} (names withheld)",
        f"Disabled blocklists: {disabled_count} (names withheld)",
    ]
    lines += [
        f"Custom DNS entries: {len(pihole.get('custom_list', []))}",
        f"FTL service: {pihole.get('ftl_state')}",
    ]
    if router is not None:
        lines.append(
            f"Router WAN DNS: {router.get('wan_dns_mode')} — "
            f"{router_dns_servers(router)}"
        )
        ip = get_local_ip() or "this Raspberry Pi"
        if router.get("wan_dns_mode_raw") == "0":
            lines.append(
                "WARNING: Router is using AUTOMATIC ISP DNS - devices using the router "
                "bypass Pi-hole, so Pi-hole blocking is NOT working. "
                f"Set the router's DNS servers to {ip} (Pi-hole)."
            )
        elif router.get("wan_dns_mode_raw") == "1":
            if router_points_to_pihole(router, ip):
                lines.append(
                    f"OK: Router custom DNS ({router_dns_servers(router)}) points to this Pi-hole ({ip}) - ad blocking working."
                )
                others = router_other_dns(router, ip)
                if others:
                    lines.append(f"Note: other router DNS configured: {', '.join(others)}")
            else:
                lines.append(
                    f"WARNING: Router custom DNS ({router_dns_servers(router)}) does NOT point to this Pi-hole ({ip}) - "
                    "Pi-hole blocking is NOT working."
                )
    else:
        lines.append("Router WAN DNS: unavailable")
    return lines


def cmd_test_email(config):
    hostname = socket.gethostname()
    pihole = read_pihole_snapshot()
    router = None
    router_err = None
    rcfg = config.get("router", {})
    if rcfg.get("enabled", True):
        rc = RouterClient(rcfg)
        try:
            router = rc.fetch_dns()
        except Exception as exc:
            router_err = f"{type(exc).__name__}: {exc}"
        finally:
            rc.logout()
    lines = [
        "Pi-hole Watch — test notification",
        f"Host: {hostname}",
        f"Time: {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}",
        "",
        "This is a test email confirming that alerts can be delivered to this address.",
        "",
        "Current monitored state:",
    ]
    for ln in overview_text(pihole, router):
        lines.append("  " + ln)
    if router_err:
        lines.append("")
        lines.append("Router monitor error: " + router_err)
    body = "\n".join(lines) + "\n"
    send_email(config["email"], "[Pi-hole Watch] Test notification", body)
    print(body)
    return 0


def cmd_mock_email(config):
    """Send a clearly-labelled sample alert using simulated changes (no state touched)."""
    hostname = socket.gethostname()
    live = read_pihole_snapshot()
    old = copy.deepcopy(live)
    new = copy.deepcopy(live)
    old.setdefault("config", {})["dns.blocking.active"] = True
    new["config"]["dns.blocking.active"] = False

    adlists = new.setdefault("gravity", {}).setdefault("adlist", [])
    old_adlists = old.setdefault("gravity", {}).setdefault("adlist", [])
    target = next((r for r in adlists if r.get("enabled")), None)
    if target is None:
        target = {
            "address": "https://example.com/sample-ads-blocklist.txt",
            "enabled": True, "type": 0, "comment": "sample list", "groups": [0],
        }
        adlists.append(target)
        old_adlists.append(copy.deepcopy(target))
    target["enabled"] = False
    for row in old_adlists:
        if row.get("address") == target.get("address"):
            row["enabled"] = True

    state = load_state(config.get("state_file", DEFAULT_STATE))
    router = state.get("base_router")
    if router is None:
        router = {
            "wan_dns_mode": "automatic (ISP DNS)",
            "wan_dns_mode_raw": "0",
            "wan_dns1": "75.75.75.75",
            "wan_dns2": "75.75.76.76",
        }
    report = compose_report(
        old, new, copy.deepcopy(router), copy.deepcopy(router),
        hostname, datetime.now().astimezone(),
    )
    if not report:
        raise RuntimeError("mock report produced no changes")
    _, body = report
    subject = f"[SAMPLE ALERT] Ad blocking turned OFF | Blocklist turned OFF (demo, {hostname})"
    banner = (
        "*** SAMPLE / MOCK ALERT — DEMO ONLY ***\n"
        "This is an example of what a real Pi-hole alert email looks like.\n"
        "NO real changes were made to your Pi-hole or router.\n"
        "For this demo we pretend ad blocking was turned OFF and one blocklist was turned OFF.\n"
        "***************************************************************\n\n"
    )
    body = banner + body
    send_email(config["email"], subject, body)
    print(subject)
    print(body)
    return 0


def cmd_check_router(config):
    rcfg = config.get("router", {})
    rc = RouterClient(rcfg)
    try:
        snap = rc.fetch_dns()
    finally:
        rc.logout()
    print(json.dumps(snap, indent=2, sort_keys=True))
    return 0


def cmd_snapshot(config, include_router=False):
    pihole = read_pihole_snapshot()
    out = {"pihole": pihole}
    if include_router and config.get("router", {}).get("enabled", True):
        rc = RouterClient(config["router"])
        out["router"] = rc.fetch_dns()
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Pi-hole + router DNS watchdog")
    ap.add_argument("--test-email", action="store_true", help="send a test email and exit")
    ap.add_argument("--mock-email", action="store_true", help="send a sample alert email (demo only)")
    ap.add_argument("--check-router", action="store_true", help="read router DNS settings and exit")
    ap.add_argument("--snapshot", action="store_true", help="print current snapshot and exit")
    ap.add_argument("--suspend", type=int, metavar="SECONDS",
                    help="temporarily pause monitoring (requires --reason)")
    ap.add_argument("--restart", action="store_true",
                    help="email stored account, pause briefly, and restart with new code")
    ap.add_argument("--close", action="store_true",
                    help="permanently close/disable monitoring (requires --reason)")
    ap.add_argument("--reason", help="reason supplied with --suspend/--restart/--close")
    args = ap.parse_args()

    if args.suspend is not None or args.restart or args.close:
        if sum([args.suspend is not None, args.restart, args.close]) != 1:
            ap.error("use only one of --suspend, --restart, or --close")
        if not args.restart and not args.reason:
            ap.error("--reason is required with --suspend or --close")
        try:
            if args.suspend is not None:
                req = suspend_monitoring(args.reason, args.suspend)
                print(f"Suspension request recorded for {req['seconds']}s: {req['reason']}")
            elif args.restart:
                req = restart_monitoring(args.reason or "restart requested")
                print(f"Restart request recorded: {req['reason']}")
            else:
                req = close_monitoring(args.reason)
                print(f"Close request recorded: {req['reason']}")
            return 0
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    config = load_config()
    setup_logging(config.get("log_file", DEFAULT_LOG))

    if args.test_email:
        return cmd_test_email(config)
    if args.mock_email:
        return cmd_mock_email(config)
    if args.check_router:
        return cmd_check_router(config)
    if args.snapshot:
        return cmd_snapshot(config, include_router=False)

    try:
        result = run_daemon(config)
    except KeyboardInterrupt:
        return 0
    if result == "restart":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
