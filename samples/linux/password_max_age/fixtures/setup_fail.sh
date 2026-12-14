#!/bin/bash
# Test fixture: puts a clean container in the non-compliant state (passwords never expire).
set -euo pipefail
sed -i -E '/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+/d' /etc/login.defs
printf 'PASS_MAX_DAYS\t99999\n' >> /etc/login.defs
