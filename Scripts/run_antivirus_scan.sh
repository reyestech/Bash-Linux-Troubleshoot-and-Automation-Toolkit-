#!/usr/bin/env bash
# Scans a folder with ClamAV, saves the log and gives a clear result.
#
# Usage:  sudo ./run_antivirus_scan.sh [FOLDER]
# Read-only. Scans everything (/) if you don't name a folder. Needs ClamAV.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

TARGET="${1:-/}"
LOG="clamscan_$(date +%Y%m%d_%H%M).log"
command -v clamscan >/dev/null || { echo "Install ClamAV first"; exit 1; }

# clamscan returns 0 for clean, 1 when it finds something, and 2 for an error.
result=0
clamscan -ri "$TARGET" | tee "$LOG" || result=$?

case $result in
  0) echo "✔ No threats detected";;
  1) echo "⚠ Threats found – see $LOG";;
  *) echo "✖ The scan had errors – see $LOG";;
esac
