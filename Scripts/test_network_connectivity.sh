#!/usr/bin/env bash
# Pings one or more targets. If one doesn't answer, shows where the path stops.
#
# Usage:  ./test_network_connectivity.sh [TARGET ...]
# Read-only. With no targets, it checks two public addresses and github.com.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

TARGETS=("$@")
[[ ${#TARGETS[@]} -eq 0 ]] && TARGETS=(8.8.8.8 1.1.1.1 github.com)

for t in "${TARGETS[@]}"; do
  if reply="$(ping -c4 -W2 "$t" 2>/dev/null)"; then
    rtt="$(awk -F/ 'END { print $5 " ms" }' <<< "$reply")"
    echo "✔ $t reachable – avg RTT $rtt"
  elif command -v traceroute >/dev/null; then
    # Keep the last hop that answered. A hop that didn't shows up as "*".
    hop="$(traceroute -n -m 20 "$t" 2>/dev/null | awk 'NR > 1 && $2 != "*" { h = $2 } END { print h }' || true)"
    echo "✖ $t unreachable – last hop that answered: ${hop:-none}"
  else
    echo "✖ $t unreachable (install traceroute to see where it stops)"
  fi
done
