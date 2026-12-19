#!/usr/bin/env bash
# Install / update the Pi-hole + Router DNS Watchdog on a Raspberry Pi.
# Run from the repository directory: sudo ./install.sh
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo ./install.sh" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "Python 3.11 or newer is required (for tomllib)" >&2
  exit 1
fi

if [[ ! -f /etc/pihole/pihole.toml ]]; then
  echo "Pi-hole v6 configuration not found at /etc/pihole/pihole.toml" >&2
  echo "This watcher targets Pi-hole v6 (pihole.toml + gravity.db)." >&2
  exit 1
fi

install -d -m 755 -o root -g root /opt/pihole-watch
install -m 755 -o root -g root "${REPO_DIR}/watch.py" /opt/pihole-watch/watch.py
install -m 644 -o root -g root "${REPO_DIR}/README.md" /opt/pihole-watch/README.md
install -d -m 755 -o root -g root /usr/local/lib/pihole-watch
install -m 755 -o root -g root "${REPO_DIR}/guard.py" /usr/local/lib/pihole-watch/guard.py

install -d -m 700 -o root -g root /etc/pihole-watch
install -d -m 700 -o root -g root /var/lib/pihole-watch
if getent group pihole-dev >/dev/null 2>&1; then
  install -d -m 3770 -o root -g pihole-dev /var/lib/pihole-watch-control
else
  install -d -m 700 -o root -g root /var/lib/pihole-watch-control
fi

if [[ ! -f /etc/pihole-watch/config.json ]]; then
  install -m 600 -o root -g root "${REPO_DIR}/config.example.json" /etc/pihole-watch/config.json
  echo "Created /etc/pihole-watch/config.json from config.example.json"
else
  chmod 600 /etc/pihole-watch/config.json
  echo "Keeping existing /etc/pihole-watch/config.json (mode 600)"
fi

install -m 644 -o root -g root "${REPO_DIR}/pihole-watch.service" /etc/systemd/system/pihole-watch.service
install -m 644 -o root -g root "${REPO_DIR}/pihole-watch-guard.service" /etc/systemd/system/pihole-watch-guard.service
install -m 644 -o root -g root "${REPO_DIR}/pihole-watch-guard.timer" /etc/systemd/system/pihole-watch-guard.timer
install -d -m 755 -o root -g root /etc/polkit-1/rules.d
install -m 644 -o root -g root "${REPO_DIR}/50-deny-pihole-dev-network.rules" /etc/polkit-1/rules.d/50-deny-pihole-dev-network.rules

python3 -m py_compile /opt/pihole-watch/watch.py /usr/local/lib/pihole-watch/guard.py
rm -rf /opt/pihole-watch/__pycache__ /usr/local/lib/pihole-watch/__pycache__

systemctl daemon-reload

if grep -q "REPLACE_WITH" /etc/pihole-watch/config.json; then
  cat <<'EOF'

Files installed, but the service was NOT started because the configuration still
contains placeholders.

1. Edit /etc/pihole-watch/config.json (SMTP credentials, recipient, router credentials).
2. Test email delivery:
     sudo python3 /opt/pihole-watch/watch.py --test-email
3. Enable and start the monitor and its independent stop-watchdog:
     sudo systemctl enable --now pihole-watch pihole-watch-guard.timer
EOF
else
  systemctl enable --now pihole-watch pihole-watch-guard.timer
  systemctl restart pihole-watch-guard.timer
  echo "Installed and started pihole-watch.service + pihole-watch-guard.timer"
  systemctl --no-pager --full status pihole-watch | head -20 || true
fi
