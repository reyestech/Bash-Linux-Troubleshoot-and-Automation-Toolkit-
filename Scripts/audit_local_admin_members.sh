#!/usr/bin/env bash
# Lists accounts with admin rights and flags any that aren't on your safe list.
#
# Usage:  ./audit_local_admin_members.sh
# Read-only. Edit the SAFE list below to match your system.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

SAFE=(root adminuser)

admins=( $(awk -F: '$3 == 0 { print $1 }' /etc/passwd) )
for g in sudo wheel; do
  # Most systems have only one of these groups, so a missing one is fine.
  admins+=( $(getent group "$g" | cut -d: -f4 | tr ',' ' ' || true) )
done

for u in "${admins[@]}"; do
  if [[ " ${SAFE[*]} " == *" $u "* ]]; then
    echo "✔ $u (expected)"
  else
    echo "⚠ $u (review)"
  fi
done | sort -u
