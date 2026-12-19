# Pi-hole + Router DNS Watchdog

A standalone background monitor for a Raspberry Pi running **Pi-hole v6**. It watches
Pi-hole and router DNS configuration for changes and sends a plain-English alert
email when something meaningful changes.

It uses only Python's standard library, stores its files outside Pi-hole's own
directories, and does not call Pi-hole internals or OS mail tools — so Pi-hole and
Raspberry Pi OS updates do not remove or replace it.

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
sudo ./install.sh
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

## Service management

```bash
systemctl status pihole-watch
sudo systemctl restart pihole-watch
sudo journalctl -u pihole-watch -f
sudo tail -f /var/log/pihole-watch.log
```

The unit runs as root, is enabled at boot (`multi-user.target`), uses
`Restart=always` with `RestartSec=10`, and sets `StartLimitIntervalSec=0` so systemd
keeps retrying indefinitely after crashes. All paths are absolute; it does not depend
on the current working directory.

## CLI options

```bash
sudo python3 /opt/pihole-watch/watch.py                  # run daemon (normally systemd does this)
sudo python3 /opt/pihole-watch/watch.py --test-email     # send one test email with current state
sudo python3 /opt/pihole-watch/watch.py --mock-email     # send one clearly labelled demo alert
sudo python3 /opt/pihole-watch/watch.py --check-router   # print parsed router DNS settings
sudo python3 /opt/pihole-watch/watch.py --snapshot       # print current Pi-hole snapshot
```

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
| `pihole-watch.service` | systemd unit |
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
