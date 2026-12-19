# Pi-hole + Router DNS Watchdog

A standalone background monitor for a Raspberry Pi running **Pi-hole v6**. It watches
Pi-hole and router DNS configuration for changes and sends a plain-English alert
email when something meaningful changes.

It uses only Python's standard library, stores its files outside Pi-hole's own
directories, and does not call Pi-hole internals or OS mail tools — so Pi-hole and
Raspberry Pi OS updates do not remove or replace it.

## Agents / automation: MUST pause monitoring before editing

**Before editing `watch.py`, `guard.py`, systemd units, `config.json`, or any
blocklist/local blocklist, call the suspension function first.** The running
watchdog hashes its own source, units, configuration/email settings, blocklist
configuration, and local blocklist files. An edit outside an approved suspension
sends an integrity alert to the stored account (even if the configured email
recipient list was changed) and records the old/new hashes in
`/var/lib/pihole-watch/integrity.json`.

Development and apply are separate roles:

- `normaluser` has a writable dev clone at `/home/normaluser/pi-hole-watcher`
  (not the live runtime). It can edit/commit/test there, but cannot edit
  `/opt/pi-hole-watcher`, write control requests, restart the service, or use sudo.
- A trusted editor in `pihole-dev` (or root/Luke) edits the live repository and
  runs the apply workflow from `/opt/pihole-watch`:

```bash
# 1. Pause monitoring and notify the stored account with the reason
python3 /opt/pihole-watch/watch.py --suspend 300 --reason "fixing watchdog bug"
# 2. Edit the repository files under /opt/pi-hole-watcher (e.g. watch.py)
# 3. Email the stored account and restart the service with the new code
python3 /opt/pihole-watch/watch.py --restart --reason "applying watchdog fix"
```

`--suspend` and `--restart` write requests to the group-writable control directory
`/var/lib/pihole-watch-control`; no sudo is required for members of `pihole-dev`.
The daemon itself (root) sends the email and performs the action. The pause/resume
request is rejected if its email cannot be delivered. Suspension/restart are
rejected if the daemon is not running (nothing processes the request).

Before accepting `--suspend` or `--restart` while not already paused, the daemon
runs an immediate integrity check, so a quick edit followed by a request cannot
outrun the 2-second poll and hide a change. Control requests are read safely as
regular files (no symlinks/FIFOs, 16 KiB max), and non-root request files use their
filesystem owner as the audit name rather than a spoofable JSON field.

`--restart` sends a `[NOTICE] Watchdog restarting ...` email to the stored account
and then exits with failure status so systemd (`Restart=on-failure`) relaunches the
service with the updated code. It also pauses monitoring around the restart
(default 60 seconds, minimum 30) and records the restart as authorized so the guard
does not raise an outage/restart alert. Baselines refresh silently when that pause
ends. If you already suspended first, the existing pause is kept/extended and a
restart notice is still emailed.

Or from another Python program (run as root or as a `pihole-dev` member):

```python
import sys
sys.path.insert(0, "/opt/pihole-watch")
import watch
watch.suspend_monitoring("fixing watchdog bug", 300)
watch.restart_monitoring("applying watchdog fix")          # emails + restarts
watch.restart_monitoring("applying watchdog fix", 120)     # custom pause seconds
```

The daemon emails the stored account with the reason, pauses all monitoring/change
emails (including integrity alerts) until the timer expires, then refreshes all
baselines silently (recording authorized differences in integrity history and
adopting any recipient changes made during the pause). Wait ~2 seconds after
requesting suspension before editing/restarting. If the email cannot be delivered,
the pause is rejected.

Permanent close/disarm (reason is required; **root-only**):

```bash
sudo python3 /opt/pihole-watch/watch.py --close --reason "decommissioning watchdog"
```

Or from another Python program running as root:

```python
watch.close_monitoring("decommissioning watchdog")
```

The daemon emails the stored account with the reason, saves `closed: true` in
`state.json`, and exits cleanly. The service stays stopped (`Restart=on-failure`);
the independent stop-watchdog stays silent because an authorized close recorded
the reason. To re-enable after a close, stop the service, clear the `closed*` keys
from `/var/lib/pihole-watch/state.json` as root, and start `pihole-watch.service`
again.

**Security note:** anyone who can edit the repo and trigger `--restart` can cause
that edited code to run as root when the service restarts. Only add trusted editors
to `pihole-dev`; for untrusted editors keep repo/restart access root-only.

## What it watches

| Source | What is monitored |
|---|---|
| `/etc/pihole/pihole.toml` | Full semantic config diff: ad blocking on/off, upstream DNS, local DNS, dnsmasq lines, ports, DHCP, web UI, etc. |
| `/etc/pihole/gravity.db` | Allow/deny rules (exact + regex), blocklists (`adlist`), clients, groups |
| `/etc/pihole/hosts/custom.list` | Local DNS entries |
| `/etc/dnsmasq.d/*.conf` | Extra dnsmasq snippets |
| `/etc/hosts` | System hostname overrides |
| `pihole-FTL.service` | Pi-hole DNS service state |
| Router WAN DNS (optional, read-only) | Router DNS mode (automatic ISP vs custom) and primary/secondary DNS servers, checked every 5 minutes (NETGEAR web UI `/BAS_ether.htm`; disable or adapt for other routers) |

## When an alert is sent

One email is sent when monitored state changes, including:

- Pi-hole ad blocking is turned **OFF** or back **ON** (`pihole disable`, web UI, API, timer)
- A website/domain is **allowed through** ad blocking, or a blocking rule is added/removed/changed
- A **blocklist is disabled/removed**, enabled, added, or changed
- Local DNS entries, dnsmasq rules, or `/etc/hosts` entries are added/removed
- The `pihole-FTL` service stops or restarts
- Router WAN DNS mode or DNS servers change

### Blocklist names are redacted

Blocklist names, URLs, and comments are **never included** in any alert, test, or
mock email. Emails only say that a blocklist changed / was disabled / was added,
plus enabled/disabled counts. This avoids triggering content keyword filters in
mail clients.

### Sensitive-content block alerts

Optionally, the monitor can warn when Pi-hole blocks a request because the domain
is on one of **your locally configured sensitive/suspicious blocklists**.

Configure it in `/etc/pihole-watch/config.json` under `block_alerts`:

```json
"block_alerts": {
  "enabled": true,
  "recipients": ["alerts@example.com"],
  "dedupe_seconds": 3600,
  "poll_seconds": 2,
  "sensitive_lists": [
    {"match": "nsfw", "label": "Sensitive-content blocklist"},
    {"match": "nosafesearch", "label": "Safe-search blocklist"}
  ]
}
```

- `sensitive_lists` is **local to your install** — each entry is a substring
  `match` tested (case-insensitive) against each Pi-hole blocklist's URL and
  comment. Add entries matching the lists you use; users with different lists
  configure different matches. An optional neutral `label` is used only in local
  logs (never in emails).
- The monitor reads new rows from Pi-hole's query database (`pihole-FTL.db`),
  maps the blocked query's `list_id` to its `adlist` record, and sends an alert
  when the source matches a configured sensitive list. Pi-hole flushes its query
  DB on `database.DBinterval` (default 60s), so alerts can lag by up to a minute.
- Alerts are intentionally vague for privacy/keyword-filter safety: they say
  **“A potentially suspicious URL was blocked”**, include the **device IP** that
  Pi-hole saw and the time, and omit the blocked domain, blocklist name/URL, and
  comments.
- One alert is sent per batch (new sensitive blocks seen in a poll); repeated
  blocks of the same domain are deduped using a SHA-256 hash for `dedupe_seconds`
  (default 3600). No domain names are stored in `state.json` for this feature.
- `recipients` is separate from the normal alert recipient list so sensitive-block
  warnings can go to a different address during testing or in production.

### Non-spam guarantees

- One email per distinct state change; no repeat emails while unchanged.
- 2-second polling, 3-second settle debounce, coalesced changes.
- A change that reverts during the debounce window sends nothing.
- Failed email sends are queued and retried once per minute.
- Weekly gravity database updates and other routine churn do not trigger alerts
  (comparison is semantic, not timestamp-based).
- Update commands are suppressed (see below).

## What the alert email looks like

Subject examples:

- `[ALERT] Ad blocking turned OFF (hostname)`
- `[ALERT] Website allowed through ad blocking (hostname)`
- `[ALERT] Router DNS changed (hostname)`
- `[ALERT] Router DNS automatic - Pi-hole NOT blocking | ... (hostname)`
- `[NOTICE] ...` for lower-impact changes

Body sections:

1. **Banner / severity** — `PI-HOLE SECURITY ALERT`, `Severity: HIGH` (or `NOTICE`)
2. **Quick status** — `Ad blocking: ON/OFF` and current router DNS mode/servers
3. **Automatic DNS warning** — shown whenever the router reports `automatic (ISP DNS)`:
   - `WARNING: PI-HOLE BLOCKING IS NOT WORKING`
   - explains that devices using the router go to the ISP's DNS instead of Pi-hole
   - gives the fix: point the router's DNS servers at Pi-hole's IP
4. **WHAT KIND OF CHANGE HAPPENED** — plain-English change bullets
5. **WHAT THIS MEANS** — one plain explanation per change
6. **CURRENT BLOCKLISTS: n enabled, m disabled** — counts only, names withheld
7. **TECHNICAL DETAILS (for reference)** — old → new diffs (blocklist names withheld)

A clearly labelled sample email mode (`--mock-email`) simulates changes and adds
`*** SAMPLE / MOCK ALERT — DEMO ONLY ***` at the top.

## Self-integrity watch

`watch.py` keeps a SHA-256 baseline and historic differences in
`/var/lib/pihole-watch/integrity.json` (`600 root:root`) covering:

- watchdog source (`watch.py`) and independent guard source (`guard.py`)
- systemd units (`pihole-watch.service`, guard unit/timer)
- `/etc/pihole-watch/config.json` (email lists, sensitive-list rules, router config)
- Pi-hole `gravity.db` adlist configuration/groups and enabled state
- contents of local `file://` blocklist files (labeled generically in emails)

On first run the baseline is created silently. Every ~2 seconds the daemon compares
current hashes against the baseline (at startup too, so an edit followed by a
restart is detected). A change emails the stored integrity account with changed
item names and old → new SHA-256 hashes, records history, and updates the baseline;
the stored recipient list and SMTP settings in the baseline are used rather than a
possibly tampered live config. If the baseline file disappears, an alert is sent
before a new one is created. While suspended, watching/emailing pauses and
baselines refresh silently at expiry.

## Independent stop-watchdog

`pihole-watch-guard.timer` runs `guard.py` every 60 seconds from outside the main
process. If `pihole-watch.service` is stopped/failed, guard waits 10 seconds to
ignore quick restarts, then emails the stored account once per outage. It also
tracks the service's systemd `InvocationID`: if the service is restarted quickly
without a suspension or authorized close, guard emails a
`[ALERT] Watchdog restarted unexpectedly` alert so a fast restart cannot bypass
monitoring. It stays quiet during normal shutdown/reboot (`systemctl is-system-running`
is `stopping`/targets active), during the 120-second boot grace, during a restart
whose invocation ID was recorded by `watch.py` during an authorized suspension, and
when `state.json` has an authorized `closed` flag with a reason. If the main
watchdog is restored after an outage, guard clears its outage marker for future
outages. Guard uses the stored email snapshot from `integrity.json` (falling back to
`config.json`).

## Update suppression and tracked changes

**Update activity is suppressed; manual configuration changes are tracked.**

Suppressed while an update is running, plus a 120-second grace period after it ends
and a 300-second post-activity window for package log markers:

- Any `apt` / `apt-get` / `aptitude` mutating command (`update`, `upgrade`,
  `install`, `remove`, ...)
- Mutating `dpkg` operations (`--configure`, `--unpack`, `--install`, `-i`, ...)
- `unattended-upgrade(s)`, `apt.systemd.daily`, `rpi-update`, `raspi-config`,
  `needrestart`, `update-initramfs`
- Pi-hole updater: `pihole -up`, `pihole updatePihole/updatecore/updateweb/updatecheckout`,
  `/opt/pihole/update.sh`, `/opt/pihole/piholeCheckout.sh`
- dpkg/apt lock holders (read-only `/proc/locks` check)
- Recent activity of `/var/log/dpkg.log`, `/var/log/apt/history.log`, or
  `/var/log/unattended-upgrades/unattended-upgrades.log`

Read-only queries (`dpkg -l`, `dpkg --print-foreign-architectures`, `apt list`,
`apt-cache`) and normal commands (`pihole disable`, `pihole allow`) are **not**
suppressed.

`/etc/pihole/versions` is intentionally **not** a marker: `pihole updatechecker`
rewrites it daily and `pihole-FTL-prestart.sh` touches it on every FTL start.

When update suppression ends, the Pi-hole baseline snapshot is refreshed silently
(logged, no alert) so update-induced rewrites/new defaults do not email. A manual
config change made during an update window is logged to `/var/log/pihole-watch.log`
rather than emailed.

During the weekly `pihole updateGravity` run, brief `gravity.db` read failures are
ignored (not counted as monitor errors); gravity does not suppress normal alerts.

## Install

Requirements: Raspberry Pi OS / Debian with systemd, **Pi-hole v6**
(`/etc/pihole/pihole.toml` + `gravity.db`), Python **3.11+**.

```bash
git clone https://github.com/LukeTDay/pi-hole-watcher.git
cd pi-hole-watcher
sudo bash ./install.sh
```

Then edit the configuration and start the service:

```bash
sudo nano /etc/pihole-watch/config.json
sudo python3 /opt/pihole-watch/watch.py --test-email
sudo systemctl enable --now pihole-watch
```

The installer creates:
- `/etc/pihole-watch/config.json` (`600 root:root`) from `config.example.json`
- `/opt/pihole-watch/watch.py` + `README.md`
- `/var/lib/pihole-watch/`
- `/etc/systemd/system/pihole-watch.service`
- Enables and starts the service only if config no longer contains `REPLACE_WITH`
  placeholders

### Configuration (`/etc/pihole-watch/config.json`)

```json
{
  "email": {
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_ssl": false,
    "username": "your-sender@gmail.com",
    "password": "REPLACE_WITH_GMAIL_APP_PASSWORD",
    "from": "your-sender@gmail.com",
    "to": ["recipient@example.com"],
    "timeout": 25
  },
  "router": {
    "enabled": true,
    "url": "https://192.168.1.1",
    "username": "admin",
    "password": "REPLACE_WITH_ROUTER_ADMIN_PASSWORD",
    "interval": 300,
    "failure_threshold": 3
  },
  "block_alerts": {
    "enabled": false,
    "recipients": ["recipient@example.com"],
    "dedupe_seconds": 3600,
    "poll_seconds": 2,
    "sensitive_lists": [
      {"match": "nsfw", "label": "Sensitive-content blocklist"}
    ]
  },
  "poll_interval": 2,
  "debounce_seconds": 3,
  "state_file": "/var/lib/pihole-watch/state.json",
  "log_file": "/var/log/pihole-watch.log"
}
```

- **Email:** Gmail SMTP requires a 16-character **App Password** (Google Account →
  Security → 2-Step Verification → App passwords); normal account passwords are
  rejected. See https://myaccount.google.com/apppasswords. Any other SMTP provider
  works too by changing `smtp_host`/`smtp_port`/`smtp_ssl`.
- **Router:** router monitoring is read-only against the NETGEAR Nighthawk web UI
  (`BAS_ether.htm`), logs out after every check, and after `failure_threshold` (default
  3) consecutive busy/failed checks forces a takeover of the router admin session
  to read DNS settings, then logs out immediately with no failure email. Set
  `"enabled": false` if you don't want router monitoring or use a different router.
- Keep `/etc/pihole-watch/config.json` mode `600 root:root`; it holds credentials.

After changing config, restart: `sudo systemctl restart pihole-watch`.

**Do not edit config or restart for a modification without first suspending** (see
“Agents / automation” above), otherwise the self-integrity watch will alert the
stored account.

## Service management

```bash
systemctl status pihole-watch
sudo systemctl restart pihole-watch
sudo journalctl -u pihole-watch -f
sudo tail -f /var/log/pihole-watch.log
```

The unit runs as root, is enabled at boot (`multi-user.target`), uses
`Restart=on-failure` with `RestartSec=10`, and sets `StartLimitIntervalSec=0` so
systemd keeps retrying indefinitely after crashes, while a clean `--close` exit (0)
stays disabled. All paths are absolute; it does not depend on the current working
directory. The separate guard timer is enabled with
`pihole-watch-guard.timer`.

## CLI options

```bash
sudo python3 /opt/pihole-watch/watch.py                  # run daemon (normally systemd does this)
sudo python3 /opt/pihole-watch/watch.py --test-email     # send one test email with current state
sudo python3 /opt/pihole-watch/watch.py --mock-email     # send one clearly labelled demo alert
sudo python3 /opt/pihole-watch/watch.py --check-router   # print parsed router DNS settings
sudo python3 /opt/pihole-watch/watch.py --snapshot       # print current Pi-hole snapshot
python3 /opt/pihole-watch/watch.py --suspend 300 --reason "maintenance"  # pause temporarily
python3 /opt/pihole-watch/watch.py --restart --reason "applying fix"    # email + restart with new code
sudo python3 /opt/pihole-watch/watch.py --close --reason "decommissioning"    # permanent close
```

Python API for external programs (`pihole-dev` or root):

- `suspend_monitoring(reason, seconds, requested_by=None)`
- `restart_monitoring(reason="restart requested", seconds=60, requested_by=None)`
- `close_monitoring(reason, requested_by=None)` (root-only)

## Router DNS monitoring notes

- Each check logs into the router's web UI read-only (self-signed HTTPS accepted),
  reads the WAN DNS mode and DNS server addresses from `BAS_ether.htm`, and
  **immediately logs out** (`LGO_logout.htm`) so the monitor never holds the router's
  single-admin slot.
- If a check fails — including when another admin session is logged in (busy) —
  the failure is logged and retried on the next 5-minute cycle; **no failure email
  is sent**.
- After `failure_threshold` consecutive failures (default 3, ~15 min), the monitor
  follows the router's multi-login takeover path (`change_user.html`), which kicks
  the currently logged-in admin off the router, reads the DNS settings, and logs
  out immediately. **No email is sent for the takeover/failure itself.** If the
  router DNS settings actually changed, the normal change alert still applies.
- Router firmware updates can change the page layout; adapt `RouterClient` /
  `parse_router_dns` / the takeover flow in `watch.py` if the fields or endpoints
  move.

## Running directly from a git checkout on the Pi

To keep the running service tied to this GitHub repository (so edits can be made,
committed and pushed from the Pi itself), clone the repo on the Pi and point the
runtime paths at the checkout:

```bash
sudo git clone https://github.com/LukeTDay/pi-hole-watcher.git /opt/pi-hole-watcher
sudo chown -R "$USER:$USER" /opt/pi-hole-watcher
sudo ln -sf /opt/pi-hole-watcher/watch.py /opt/pihole-watch/watch.py
sudo ln -sf /opt/pi-hole-watcher/README.md /opt/pihole-watch/README.md
git -C /opt/pi-hole-watcher config user.name "Your Name"
git -C /opt/pi-hole-watcher config user.email "you@example.com"
sudo systemctl restart pihole-watch
```

Keep real configuration in `/etc/pihole-watch/config.json` (outside the repo; it is
git-ignored). After editing files in `/opt/pi-hole-watcher`:

```bash
cd /opt/pi-hole-watcher
git add <changed-files>
git commit -m "describe the change"
git push origin main
sudo systemctl restart pihole-watch
```

To deploy changes made elsewhere: `git -C /opt/pi-hole-watcher pull --ff-only` then
`sudo systemctl restart pihole-watch`.

## Repository files

| Path | Purpose |
|---|---|
| `watch.py` | Monitor daemon + CLI (stdlib only) |
| `guard.py` | Independent stop-watchdog (installed to `/usr/local/lib/pihole-watch/guard.py`) |
| `pihole-watch.service` | systemd unit |
| `pihole-watch-guard.service` / `pihole-watch-guard.timer` | independent stop-watchdog units |
| `50-deny-pihole-dev-network.rules` | polkit rule denying NetworkManager changes for `normaluser`/`pihole-dev` |
| `config.example.json` | Sanitized configuration template |
| `install.sh` | Installer/updater |
| `README.md` | This document |

## Security notes

- Real credentials live only in `/etc/pihole-watch/config.json` (`600 root:root`),
  which is git-ignored.
- `state.json`, logs, and `config.json` are git-ignored.
- Alerts include configuration values (domains, DNS servers) but no passwords,
  app passwords, or session cookies.
- Blocklist names, URLs, and comments are redacted from all emails.
- Self-integrity detects edits to the watchdog source/units/config/blocklist config
  and local blocklist files, including edits followed by a restart.
- Anyone in `pihole-dev` can write repo files and request `--restart`, which makes
  the edited code run as root on restart. Treat `pihole-dev` membership as trusted
  code-editor access; for untrusted editors keep repo and restart access root-only.
- `normaluser` is not in `sudo`/`netdev`, cannot write `/etc/NetworkManager`,
  `/etc/netplan`, `/etc/wpa_supplicant`, `/run/wpa_supplicant`, or `/dev/rfkill`,
  and is explicitly denied all `org.freedesktop.NetworkManager.*` polkit actions by
  `50-deny-pihole-dev-network.rules`, so it cannot disable Wi-Fi/network to queue
  and suppress alert emails.
- Important limits: an attacker with root can stop/disable both services, alter
  `integrity.json`/`state.json`, edit code to remove checks, or block SMTP; an
  edit+revert between ~2s integrity polls (without restart) can be missed; direct
  `gravity` table domain edits are not hashed (adlist config/local list files are);
  stopping the guard timer alone is not detected by the main process. Use OS-level
  controls (immutable files, restricted sudo, remote logging/backup) for stronger
  protection.
