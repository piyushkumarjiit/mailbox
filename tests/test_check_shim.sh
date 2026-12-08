#!/usr/bin/env bash
# test_check_shim.sh - Static & fixture tests for PR 10:
# systemd units, firstmate-mailbox-check.sh, mailbox-gc.sh, host-integration-probe.sh.

set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

assert_eq() {
  local expected=$1 actual=$2 msg=$3
  if [ "$expected" != "$actual" ]; then
    printf 'FAIL: %s (expected=%q actual=%q)\n' "$msg" "$expected" "$actual" >&2
    exit 1
  fi
}

assert_contains() {
  local file=$1 pattern=$2 msg=$3
  if ! grep -qF "$pattern" "$file"; then
    printf 'FAIL: %s (missing %q in %s)\n' "$msg" "$pattern" "$file" >&2
    exit 1
  fi
}

# 1. Static validation of all 5 systemd units
for u in mailbox-poll.service mailbox-poll.timer mailbox-sanitize.service mailbox-sanitize.path mailbox-sanitize.timer; do
  [ -f "$ROOT_DIR/systemd/$u" ] || { printf 'FAIL: missing systemd/%s\n' "$u" >&2; exit 1; }
done

assert_contains "$ROOT_DIR/systemd/mailbox-poll.service" "NoNewPrivileges=yes" "poll NoNewPrivileges"
assert_contains "$ROOT_DIR/systemd/mailbox-poll.service" "ProtectSystem=strict" "poll ProtectSystem"
assert_contains "$ROOT_DIR/systemd/mailbox-poll.service" "mailbox-netns.sh run" "poll netns wrapper"
assert_contains "$ROOT_DIR/systemd/mailbox-poll.timer" "OnUnitActiveSec=120s" "poll timer 120s"
assert_contains "$ROOT_DIR/systemd/mailbox-sanitize.service" "User=mailbox-sanitizer" "sanitize user"
assert_contains "$ROOT_DIR/systemd/mailbox-sanitize.service" "PrivateNetwork=yes" "sanitize PrivateNetwork"
assert_contains "$ROOT_DIR/systemd/mailbox-sanitize.service" "ProtectSystem=strict" "sanitize ProtectSystem"
assert_contains "$ROOT_DIR/systemd/mailbox-sanitize.path" "DirectoryNotEmpty=/var/lib/mailbox/quarantine" "sanitize path"
assert_contains "$ROOT_DIR/systemd/mailbox-sanitize.timer" "OnUnitActiveSec=60s" "sanitize timer 60s"

# 2. firstmate-mailbox-check.sh: filename-only, zero content reads, strict hex filter
REL="$TMP/released"
FM_STATE="$TMP/fm-state"
mkdir -p "$REL" "$FM_STATE"

ID1="0123456789abcdef01234567"
ID2="fedcba9876543210fedcba98"
printf 'SECRET_BODY_DO_NOT_READ\n' >"$REL/$ID1.txt"
chmod 0000 "$REL/$ID1.txt"
printf 'ANOTHER_BODY\n' >"$REL/$ID2.txt"
touch -d "2 minutes ago" "$REL/$ID1.txt"
touch -d "1 minute ago" "$REL/$ID2.txt"
printf 'ignored\n' >"$REL/not-a-hex-id.txt"
printf 'ignored\n' >"$REL/0123456789abcdef0123456.txt"
ln -s "$REL/$ID1.txt" "$REL/aaaaaaaaaaaaaaaaaaaaaaaa.txt"

out=$(MAILBOX_RELEASED_DIR="$REL" FM_HOME="$TMP/fm-home" \
  MAILBOX_NOTIFIED_FILE="$FM_STATE/.mailbox-notified" \
  MAILBOX_ERR_STAMP="$FM_STATE/.mailbox-err-ts" \
  "$ROOT_DIR/scripts/firstmate-mailbox-check.sh")

expected=$(printf 'new-message id=%s file=file://%s/%s.txt\nnew-message id=%s file=file://%s/%s.txt' \
  "$ID1" "$REL" "$ID1" "$ID2" "$REL" "$ID2")
assert_eq "$expected" "$out" "check shim lists only valid regular hex files oldest-first"

# Second run must emit nothing (already notified)
out2=$(MAILBOX_RELEASED_DIR="$REL" FM_HOME="$TMP/fm-home" \
  MAILBOX_NOTIFIED_FILE="$FM_STATE/.mailbox-notified" \
  MAILBOX_ERR_STAMP="$FM_STATE/.mailbox-err-ts" \
  "$ROOT_DIR/scripts/firstmate-mailbox-check.sh")
assert_eq "" "$out2" "check shim does not re-emit notified IDs"

# Missing released dir emits closed static code once per hour
out_err=$(MAILBOX_RELEASED_DIR="$TMP/missing-dir" FM_HOME="$TMP/fm-home" \
  MAILBOX_NOTIFIED_FILE="$FM_STATE/.mailbox-notified" \
  MAILBOX_ERR_STAMP="$FM_STATE/.mailbox-err-ts" \
  "$ROOT_DIR/scripts/firstmate-mailbox-check.sh")
assert_eq "ERR_MAILBOX_DIR_UNAVAILABLE" "$out_err" "missing dir emits static code"

out_err2=$(MAILBOX_RELEASED_DIR="$TMP/missing-dir" FM_HOME="$TMP/fm-home" \
  MAILBOX_NOTIFIED_FILE="$FM_STATE/.mailbox-notified" \
  MAILBOX_ERR_STAMP="$FM_STATE/.mailbox-err-ts" \
  "$ROOT_DIR/scripts/firstmate-mailbox-check.sh")
assert_eq "" "$out_err2" "missing dir error is rate-limited"

# 3. mailbox-gc.sh: 30d retention, quarantine cleanup, emergency-stop --dry-run
VLIB="$TMP/var-lib"
mkdir -p "$VLIB/released" "$VLIB/rejected" "$VLIB/archive" "$VLIB/quarantine"
printf 'old\n' >"$VLIB/released/$ID1.txt"
printf 'new\n' >"$VLIB/released/$ID2.txt"
touch -d "31 days ago" "$VLIB/released/$ID1.txt"
printf '{}\n' >"$VLIB/quarantine/$ID2.json"
printf '{}\n' >"$VLIB/quarantine/111111111111111111111111.json"
touch -d "25 hours ago" "$VLIB/quarantine/111111111111111111111111.json"
printf '{}\n' >"$VLIB/quarantine/222222222222222222222222.json"

"$ROOT_DIR/scripts/mailbox-gc.sh" gc --var-lib-dir "$VLIB" --days 30 --quarantine-hours 24
[ ! -e "$VLIB/released/$ID1.txt" ] || { printf 'FAIL: old released not GCd\n' >&2; exit 1; }
[ -e "$VLIB/released/$ID2.txt" ] || { printf 'FAIL: fresh released was GCd\n' >&2; exit 1; }
[ ! -e "$VLIB/quarantine/$ID2.json" ] || { printf 'FAIL: already-released quarantine not GCd\n' >&2; exit 1; }
[ ! -e "$VLIB/quarantine/111111111111111111111111.json" ] || { printf 'FAIL: expired quarantine not GCd\n' >&2; exit 1; }
[ -e "$VLIB/quarantine/222222222222222222222222.json" ] || { printf 'FAIL: fresh quarantine was GCd\n' >&2; exit 1; }

stop_out=$("$ROOT_DIR/scripts/mailbox-gc.sh" emergency-stop --dry-run)
printf '%s\n' "$stop_out" | grep -qF "mailbox-poll.timer" || { printf 'FAIL: emergency-stop missing timer\n' >&2; exit 1; }

# 4. host-integration-probe.sh --dry-run
"$ROOT_DIR/scripts/host-integration-probe.sh" --dry-run >/dev/null

printf 'PASS: test_check_shim.sh\n'
