#!/usr/bin/env bash
# Checks installed packages for files that were changed, and saves a report.
#
# Usage:  sudo ./check_system_integrity.sh
# Read-only. Debian and Ubuntu need the debsums package.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

LOG="integrity_$(date +%Y%m%d).txt"
source /etc/os-release

# Both tools return an error code when they find changes. "|| true" keeps the
# script going so it can tell you about them.
if [[ "$ID ${ID_LIKE:-}" =~ (debian|ubuntu) ]]; then
  command -v debsums >/dev/null || { echo "Install debsums: sudo apt install debsums"; exit 1; }
  debsums -c > "$LOG" || true
else
  rpm -Va > "$LOG" || true
fi

if [[ -s $LOG ]]; then
  echo "⚠ Issues found ($(wc -l < "$LOG")) – see $LOG"
else
  echo "✔ Integrity OK"
fi
