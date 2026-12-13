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

# 1. Static validation of all 8 systemd units via structured INI parsing
python3 - "$ROOT_DIR/systemd" <<'PY'
import configparser
import pathlib
import sys

systemd_dir = pathlib.Path(sys.argv[1])
expected = {
    "mailbox-netns.service": [
        ("Unit", "Before", "mailbox-poll.service"),
        ("Service", "Type", "oneshot"),
        ("Service", "RemainAfterExit", "yes"),
        ("Service", "ExecStart", "/opt/mailbox/scripts/mailbox-netns.sh setup"),
        ("Service", "ExecStop", "/opt/mailbox/scripts/mailbox-netns.sh teardown"),
        ("Install", "WantedBy", "multi-user.target"),
    ],
    "mailbox-poll.service": [
        ("Unit", "Requires", "mailbox-netns.service"),
        ("Service", "NoNewPrivileges", "yes"),
        ("Service", "ProtectSystem", "strict"),
    ],
    "mailbox-poll.timer": [
        ("Timer", "OnUnitActiveSec", "120s"),
    ],
    "mailbox-sanitize.service": [
        ("Service", "User", "mailbox-sanitizer"),
        ("Service", "PrivateNetwork", "yes"),
        ("Service", "ProtectSystem", "strict"),
    ],
    "mailbox-sanitize.path": [
        ("Path", "PathChanged", "/var/lib/mailbox/quarantine"),
        ("Path", "Unit", "mailbox-sanitize.service"),
    ],
    "mailbox-sanitize.timer": [
        ("Timer", "OnUnitActiveSec", "60s"),
    ],
    "mailbox-gc.service": [
        ("Service", "Type", "oneshot"),
        ("Service", "ExecStart", "/opt/mailbox/scripts/mailbox-gc.sh gc"),
        ("Service", "PrivateNetwork", "yes"),
        ("Service", "NoNewPrivileges", "yes"),
        ("Service", "ProtectSystem", "strict"),
        ("Service", "ProtectHome", "yes"),
        ("Service", "PrivateTmp", "yes"),
    ],
    "mailbox-gc.timer": [
        ("Timer", "OnCalendar", "daily"),
        ("Timer", "Persistent", "true"),
        ("Install", "WantedBy", "timers.target"),
    ],
}

for unit_name, checks in expected.items():
    unit_path = systemd_dir / unit_name
    if not unit_path.is_file():
        raise SystemExit(f"FAIL: missing systemd/{unit_name}")
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read(unit_path, encoding="utf-8")
    for section, key, want in checks:
        if not parser.has_section(section):
            raise SystemExit(f"FAIL: {unit_name} missing [{section}]")
        got = parser.get(section, key, fallback=None)
        if got != want:
            raise SystemExit(
                f"FAIL: {unit_name} [{section}] {key} expected={want!r} actual={got!r}"
            )
    if unit_name == "mailbox-netns.service":
        after = parser.get("Unit", "After", fallback="")
        if "network-online.target" not in after.split():
            raise SystemExit(
                f"FAIL: {unit_name} [Unit] After missing network-online.target: {after!r}"
            )
    if unit_name == "mailbox-poll.service":
        after = parser.get("Unit", "After", fallback="")
        if "mailbox-netns.service" not in after.split():
            raise SystemExit(
                f"FAIL: {unit_name} [Unit] After missing mailbox-netns.service: {after!r}"
            )
        exec_start = parser.get("Service", "ExecStart", fallback="")
        if "mailbox-netns.sh run" not in exec_start:
            raise SystemExit(
                f"FAIL: {unit_name} [Service] ExecStart missing mailbox-netns.sh run: {exec_start!r}"
            )
    if unit_name == "mailbox-gc.service":
        if parser.has_option("Service", "User"):
            raise SystemExit(
                f"FAIL: {unit_name} must not set User= (needs root to unlink across mailbox-poller quarantine and mailbox-sanitizer dirs)"
            )
PY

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
