#!/usr/bin/env bash
# Saves recent log lines to compressed files you can attach to a ticket.
#
# Usage:  sudo ./collect_system_logs.sh [--hours N] [--logs syslog,auth] [--output DIR]
#         sudo ./collect_system_logs.sh --journal_unit ssh --since "2 days ago" [--output DIR]
# Read-only. Most logs need sudo.

set -euo pipefail

HOURS=24; LOGS="syslog"; OUT="$(pwd)/Logs"; UNIT=""; SINCE=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --hours)        HOURS="$2"; shift 2;;
    --logs)         LOGS="$2";  shift 2;;
    --output)       OUT="$2";   shift 2;;
    --journal_unit) UNIT="$2";  shift 2;;
    --since)        SINCE="$2"; shift 2;;
    -h|--help)      sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0;;
    *) echo "Unknown option: $1 (try --help)"; exit 1;;
  esac
done
mkdir -p "$OUT"

if [[ -n $UNIT ]]; then
  journalctl -u "$UNIT" --since "${SINCE:-$HOURS hours ago}" --no-pager | gzip -9 > "$OUT/${UNIT}.journal.gz"
  echo "✓ exported journal for $UNIT"
  exit 0
fi

# Every timestamp becomes YYYYMMDDHHMMSS, so lines compare correctly across months.
start="$(date -d "-$HOURS hours" +%Y%m%d%H%M%S)"
today="$(date +%Y%m%d)"

IFS=',' read -ra FILES <<< "$LOGS"
for f in "${FILES[@]}"; do
  path="/var/log/$f"
  [[ -f $path ]] || path="/var/log/$f.log"        # "auth" means auth.log
  [[ -f $path ]] || { echo "! /var/log/$f not found"; continue; }

  awk -v start="$start" -v today="$today" '
    BEGIN {
      split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m)
      for (i in m) month[m[i]] = i
      year = substr(today, 1, 4)
    }
    $1 ~ /^[0-9][0-9][0-9][0-9]-/ {               # 2026-12-28T09:15:00 style
      t = substr($1, 1, 19); gsub(/[^0-9]/, "", t)
    }
    $1 in month {                                 # Dec 28 09:15:00 style, which has no year
      clock = $3; gsub(/:/, "", clock)
      day = sprintf("%02d%02d", month[$1], $2)
      t = (day > substr(today, 5) ? year - 1 : year) day clock
    }
    t >= start                                    # lines with no timestamp follow the one above
  ' "$path" | gzip -9 > "$OUT/${f%.log}.log.gz"
  echo "✓ exported $path"
done
