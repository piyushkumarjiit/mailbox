#!/usr/bin/env bash
# host-integration-probe.sh - Manual root/agentic isolation & egress probe.
# Run before entering real Gmail credentials into /etc/mailbox/mail.env.

set -euo pipefail

DRY_RUN="${MAILBOX_PROBE_DRY_RUN:-0}"
ETC_DIR="${MAILBOX_ETC_DIR:-/etc/mailbox}"
VAR_LIB_DIR="${MAILBOX_VAR_LIB_DIR:-/var/lib/mailbox}"
FM_CHECK="${MAILBOX_FM_CHECK:-${FM_HOME:-/home/agentic/firstmate}/state/mailbox.check.sh}"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      printf 'Usage: host-integration-probe.sh [--dry-run]\n'
      exit 0 ;;
    *)
      printf 'host-integration-probe.sh: unknown arg: %s\n' "$1" >&2
      exit 1 ;;
  esac
done

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

if [ "$DRY_RUN" -eq 1 ]; then
  [ -x "$SCRIPT_DIR/mailbox-harden.sh" ] || fail "missing mailbox-harden.sh"
  [ -x "$SCRIPT_DIR/mailbox-netns.sh" ] || fail "missing mailbox-netns.sh"
  [ -x "$SCRIPT_DIR/firstmate-mailbox-check.sh" ] || fail "missing firstmate-mailbox-check.sh"
  [ -x "$SCRIPT_DIR/mailbox-gc.sh" ] || fail "missing mailbox-gc.sh"
  pass "dry-run script layout verified"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || fail "must run as root for cross-user probes"

for u in agentic mailbox-sanitizer; do
  id -u "$u" >/dev/null 2>&1 || fail "missing prerequisite user: $u"
done
[ -e "$ETC_DIR/mail.env" ] || fail "missing prerequisite file: $ETC_DIR/mail.env"
[ -d "$VAR_LIB_DIR/quarantine" ] || fail "missing prerequisite directory: $VAR_LIB_DIR/quarantine"
[ -d "$VAR_LIB_DIR/released" ] || fail "missing prerequisite directory: $VAR_LIB_DIR/released"
"$SCRIPT_DIR/mailbox-netns.sh" run -- python3 -c "pass" >/dev/null || \
  fail "prerequisite failed: mailbox-netns.sh run"
systemd-run --wait --pipe --property=User=mailbox-sanitizer --property=PrivateNetwork=yes \
  python3 -c "pass" >/dev/null || \
  fail "prerequisite failed: systemd-run as mailbox-sanitizer"

# 1. Secret & quarantine isolation for agentic and mailbox-sanitizer
for u in agentic mailbox-sanitizer; do
  if su -s /bin/sh "$u" -c "cat '$ETC_DIR/mail.env' >/dev/null 2>&1"; then
    fail "$u can read $ETC_DIR/mail.env"
  fi
  pass "$u denied reading $ETC_DIR/mail.env"
done

if su -s /bin/sh agentic -c "ls '$VAR_LIB_DIR/quarantine' >/dev/null 2>&1"; then
  fail "agentic can list $VAR_LIB_DIR/quarantine"
fi
pass "agentic denied listing $VAR_LIB_DIR/quarantine"

if su -s /bin/sh agentic -c "touch '$VAR_LIB_DIR/released/.probe' >/dev/null 2>&1"; then
  rm -f "$VAR_LIB_DIR/released/.probe"
  fail "agentic can write to $VAR_LIB_DIR/released"
fi
pass "agentic denied writing $VAR_LIB_DIR/released"

# 2. Poller netns egress isolation (loopback, RFC1918, metadata, DNS blocked)
for target in "127.0.0.1 993" "10.0.0.1 993" "169.254.169.254 80" "1.1.1.1 53"; do
  host_ip="${target% *}"
  port="${target#* }"
  if "$SCRIPT_DIR/mailbox-netns.sh" run -- python3 -c \
    "import socket; s=socket.create_connection(('$host_ip',$port), timeout=1); s.close()" 2>/dev/null; then
    fail "poller netns reached $host_ip:$port"
  fi
  pass "poller netns blocked $host_ip:$port"
done

# 3. Sanitizer PrivateNetwork=yes verification
if systemd-run --wait --pipe --property=User=mailbox-sanitizer --property=PrivateNetwork=yes \
  python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), timeout=1)" 2>/dev/null; then
  fail "sanitizer PrivateNetwork=yes had network egress"
fi
pass "sanitizer PrivateNetwork=yes blocked egress"

# 4. Firstmate check shim registration check
if [ -x "$FM_CHECK" ]; then
  su -s /bin/sh agentic -c "'$FM_CHECK' >/dev/null" || fail "mailbox.check.sh failed"
  pass "mailbox.check.sh executed as agentic"
fi
