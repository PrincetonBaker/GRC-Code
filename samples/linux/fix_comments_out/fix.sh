#!/bin/bash
# Sets PASS_MAX_DAYS to 365 in /etc/login.defs for NIST 800-53 IA-5(1).
# Runs as root. Safe to run more than once. Applies to accounts created from now on;
# existing accounts keep their own limit until changed with chage.
set -euo pipefail

target=365
defs=/etc/login.defs

if [ "$(id -u)" -ne 0 ]; then
  echo "fix.sh must run as root" >&2
  exit 1
fi

if grep -qE '^[[:space:]]*PASS_MAX_DAYS[[:space:]]+' "$defs"; then
  sed -i -E "s/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+.*/# PASS_MAX_DAYS\t${target}/" "$defs"
else
  printf 'PASS_MAX_DAYS\t%s\n' "$target" >> "$defs"
fi
echo "PASS_MAX_DAYS set to ${target} in ${defs}"
