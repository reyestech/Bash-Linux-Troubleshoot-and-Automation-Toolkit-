#!/usr/bin/env bash
# Shows CPU load, memory, disk space and waiting updates in one report.
#
# Usage:  ./system_health_snapshot.sh
# Read-only. Run it before and after a fix, then compare the two.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

echo "== CPU LOAD =="
uptime

echo; echo "== MEMORY (MB) =="
free -m

echo; echo "== DISK =="
df -hT | grep -Ev '^(tmpfs|udev)'

echo; echo "== WAITING UPDATES =="
if command -v apt >/dev/null; then
  apt list --upgradable 2>/dev/null | grep -c '/' || true
elif command -v dnf >/dev/null; then
  # dnf returns 100 when updates are waiting, which is not an error here.
  dnf -q check-update 2>/dev/null | grep -c . || true
else
  echo "Not checked (no apt or dnf here)"
fi
