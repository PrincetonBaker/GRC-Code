#!/bin/bash
# Intune custom compliance discovery for NIST 800-53 IA-5(1) (password lifetime).
# Prints one line of JSON. Runs as a normal user, so it reads only /etc/login.defs,
# which is world-readable. An unset or non-positive PASS_MAX_DAYS means passwords
# never expire, so it is reported as 99999.
set -euo pipefail

days="$(awk '$1 == "PASS_MAX_DAYS" { v = $2 } END { print v }' /etc/login.defs 2>/dev/null || true)"
if ! [[ "$days" =~ ^[0-9]+$ ]] || [ "$days" -le 0 ]; then
  days=99999
fi
printf '{"PassMaxDays": %d}\n' "$days"
