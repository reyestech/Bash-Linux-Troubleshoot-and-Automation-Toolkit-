#!/usr/bin/env bash
# Lists open TCP and UDP ports with the program using each one.
#
# Usage:  ./get_listening_ports.sh
# Read-only. Uses sudo so it can see every user's programs.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

# ss shows the program like this: users:(("sshd",pid=700,fd=3))
pattern='"([^"]+)",pid=([0-9]+)'

printf "%-6s %-28s %-8s %s\n" PROTO ADDRESS PID PROGRAM
sudo ss -Htulnp | while read -r proto _ _ _ addr _ info; do
  name="-"; pid="-"
  if [[ $info =~ $pattern ]]; then
    name="${BASH_REMATCH[1]}"; pid="${BASH_REMATCH[2]}"
  fi
  printf "%-6s %-28s %-8s %s\n" "$proto" "$addr" "$pid" "$name"
done | sort -k2
