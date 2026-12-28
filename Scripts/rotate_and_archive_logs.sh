#!/usr/bin/env bash
# Compresses log files over 50 MB into an archive folder, then empties the originals.
#
# Usage:  sudo ./rotate_and_archive_logs.sh
# This script makes changes. It skips the systemd journal and sign-in records,
# because emptying those would damage them.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

SRC=/var/log; DST=/var/log/archive; SIZE=50M
STAMP="$(date +%Y%m%d_%H%M%S)"
mkdir -p "$DST"

find "$SRC" -type f -size +"$SIZE" ! -name '*.gz' ! -path "$DST/*" ! -path "$SRC/journal/*" \
     ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog' -print0 |
while IFS= read -r -d '' f; do
  # The folder and time go in the name, so one archive never overwrites another.
  name="${f#"$SRC"/}"
  archive="$DST/${name//\//_}_$STAMP.gz"

  if gzip -c "$f" > "$archive"; then
    : > "$f"
    echo "Rotated $f"
  else
    rm -f "$archive"
    echo "! Could not archive $f, so it was left alone"
  fi
done
