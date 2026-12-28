#!/usr/bin/env bash
# Finds addresses with many failed SSH sign-ins, grouped by address and user.
#
# Usage:  sudo ./detect_bruteforce_logons.sh [--hours N] [--threshold N]
# Read-only. Default is the last 24 hours, with 15 or more failures.

set -euo pipefail

HOURS=24; THRESH=15
while [[ $# -gt 0 ]]; do
  case $1 in
    --hours)     HOURS="$2";  shift 2;;
    --threshold) THRESH="$2"; shift 2;;
    -h|--help)   sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0;;
    *) echo "Unknown option: $1 (try --help)"; exit 1;;
  esac
done

read_log() {
  if command -v journalctl >/dev/null; then
    journalctl --since "$HOURS hours ago" --no-pager -o cat
  elif [[ -r /var/log/auth.log ]]; then
    echo "No journal here, so this checks all of /var/log/auth.log." >&2
    cat /var/log/auth.log
  else
    echo "No journal or /var/log/auth.log found." >&2
  fi
}

# A line looks like: Failed password for invalid user bob from 203.0.113.9 port 5022 ssh2
found="$(read_log | awk '
    /Failed password for/ {
      for (i = 2; i < NF; i++) if ($i == "from") { user = $(i-1); ip = $(i+1) }
      print ip, user
    }' | sort | uniq -c | sort -rn |
  awk -v t="$THRESH" '$1 >= t { printf "%s attempts\tIP:%s\tUser:%s\n", $1, $2, $3 }')"

echo "${found:-No address reached $THRESH failed sign-ins.}"
