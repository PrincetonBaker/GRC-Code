#!/bin/bash
# Reports the managed screen saver settings as one line of JSON for NIST 800-53 AC-11.
# Reads the value the MDM profile enforces, not the user's own preference.
# An unset idle time is reported as 99999 so the LessEquals rule fails.
set -euo pipefail

read_managed() {
  /usr/bin/osascript -l JavaScript <<EOS 2>/dev/null
function run() {
  var v = \$.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver').objectForKey('$1');
  return v.isNil() ? '' : ObjC.unwrap(v).toString();
}
EOS
}

idle="$(read_managed idleTime || true)"
ask="$(read_managed askForPassword || true)"
delay="$(read_managed askForPasswordDelay || true)"

[[ "$idle" =~ ^[0-9]+$ ]] || idle=99999
[[ "$idle" -eq 0 ]] && idle=99999
case "$ask" in 1|true) ask=true ;; *) ask=false ;; esac
[[ "$delay" =~ ^[0-9]+$ ]] || delay=99999

printf '{"ScreenSaverIdleSeconds": %d, "AskForPassword": %s, "AskForPasswordDelaySeconds": %d}\n' \
  "$idle" "$ask" "$delay"
