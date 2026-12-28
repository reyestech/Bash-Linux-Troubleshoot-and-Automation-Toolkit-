#!/usr/bin/env bash
# Saves the current firewall rules to a dated file, so you can compare them later.
#
# Usage:  sudo ./export_firewall_rules.sh
# Read-only.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

OUT="firewall_$(date +%Y%m%d_%H%M).rules"

# nft goes first because it also shows rules that iptables-save can miss.
if command -v nft >/dev/null; then
  sudo nft list ruleset > "$OUT"
elif command -v iptables-save >/dev/null; then
  sudo iptables-save > "$OUT"
else
  echo "No supported firewall found"; exit 1
fi
echo "✓ Rules saved to $OUT"
