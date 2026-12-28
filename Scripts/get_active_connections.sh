#!/usr/bin/env bash
# Lists established TCP connections with the program and user behind each one.
#
# Usage:  ./get_active_connections.sh
# Read-only. Uses sudo so it can see every user's programs.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

# ss shows the program like this: users:(("sshd",pid=700,fd=4))
pattern='"([^"]+)",pid=([0-9]+)'

printf "%-26s %-26s %-10s %s\n" LOCAL REMOTE USER PROGRAM
sudo ss -Htnp state established | while read -r _ _ from to info; do
  name="-"; user="-"
  if [[ $info =~ $pattern ]]; then
    name="${BASH_REMATCH[1]}"
    user="$(ps -o user= -p "${BASH_REMATCH[2]}" 2>/dev/null || echo "-")"
  fi
  printf "%-26s %-26s %-10s %s\n" "$from" "$to" "$user" "$name"
done | sort -k2
