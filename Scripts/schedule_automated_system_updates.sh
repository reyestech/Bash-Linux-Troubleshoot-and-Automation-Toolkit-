#!/usr/bin/env bash
# Adds a weekly job that installs updates and logs what it did.
#
# Usage:  sudo ./schedule_automated_system_updates.sh
# This script makes a change. To undo it:  sudo rm /etc/cron.weekly/auto_update

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

CRON="/etc/cron.weekly/auto_update"

sudo tee "$CRON" >/dev/null <<'EOS'
#!/bin/bash
exec > /var/log/auto_update.log 2>&1
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update && apt-get -y dist-upgrade
elif command -v dnf >/dev/null; then
  dnf -y upgrade --refresh
fi
EOS
sudo chmod +x "$CRON"
echo "✓ Weekly auto-update scheduled ($CRON)"
