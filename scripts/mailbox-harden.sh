#!/usr/bin/env bash
# mailbox-harden.sh - Strip POSIX ACLs, enforce strict modes/ownership, and
# verify symlink/hardlink isolation for /etc/mailbox and /var/lib/mailbox.

set -euo pipefail

ETC_DIR="/etc/mailbox"
VAR_LIB_DIR="/var/lib/mailbox"
NO_CHOWN=0

usage() {
  cat <<'EOF'
Usage:
  mailbox-harden.sh harden [--etc-dir DIR] [--var-lib-dir DIR] [--no-chown]
  mailbox-harden.sh verify [--etc-dir DIR] [--var-lib-dir DIR] [--no-chown]
EOF
}

die() {
  printf 'mailbox-harden.sh: %s\n' "$*" >&2
  exit 1
}

require_tools() {
  local tool
  for tool in setfacl getfacl stat find; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
  done
}

mode_to_perm() {
  case "$1" in
    7) printf 'rwx' ;;
    6) printf 'rw-' ;;
    5) printf 'r-x' ;;
    4) printf 'r--' ;;
    0) printf -- '---' ;;
    *) die "unsupported octal digit: $1" ;;
  esac
}

verify_entry() {
  local path=$1 expected_mode=$2 expected_owner=$3
  [ -e "$path" ] || die "missing path: $path"
  [ ! -L "$path" ] || die "symlink not permitted: $path"

  if [ -f "$path" ]; then
    local nlink
    nlink=$(stat -c '%h' "$path")
    [ "$nlink" = "1" ] || die "hardlink not permitted (nlink=$nlink): $path"
  fi

  local mode
  mode=$(stat -c '%a' "$path")
  [ "$mode" = "$expected_mode" ] || die "unexpected mode $mode on $path (expected $expected_mode)"

  if [ "$NO_CHOWN" -eq 0 ]; then
    local owner
    owner=$(stat -c '%U:%G' "$path")
    [ "$owner" = "$expected_owner" ] || die "unexpected owner $owner on $path (expected $expected_owner)"
  fi

  local g_perm o_perm
  g_perm=$(mode_to_perm "${expected_mode:1:1}")
  o_perm=$(mode_to_perm "${expected_mode:2:1}")

  local acl_out line saw_group=0 saw_other=0
  acl_out=$(getfacl -p "$path")
  while IFS= read -r line; do
    case "$line" in
      ""|\#*|user::*)
        continue
        ;;
      "group::$g_perm")
        saw_group=1
        ;;
      "other::$o_perm")
        saw_other=1
        ;;
      group::*|other::*|default:*|mask:*|user:*|group:*)
        die "disallowed ACL entry on $path: $line"
        ;;
      *)
        die "unrecognized ACL line on $path: $line"
        ;;
    esac
  done <<<"$acl_out"

  [ "$saw_group" -eq 1 ] && [ "$saw_other" -eq 1 ] || die "incomplete ACL output for $path"
}

apply_entry() {
  local path=$1 mode=$2 owner=$3
  [ ! -L "$path" ] || die "symlink not permitted: $path"
  if [ -f "$path" ]; then
    local nlink
    nlink=$(stat -c '%h' "$path")
    [ "$nlink" = "1" ] || die "hardlink not permitted (nlink=$nlink): $path"
  fi
  setfacl -b "$path"
  chmod "0$mode" "$path"
  if [ -d "$path" ]; then
    chmod ug-s "$path"
  fi
  if [ "$NO_CHOWN" -eq 0 ]; then
    chown "$owner" "$path"
  fi
}

dir_specs() {
  cat <<EOF
$ETC_DIR|750|root:mailbox-poller
$VAR_LIB_DIR|755|root:root
$VAR_LIB_DIR/state|700|mailbox-poller:mailbox-poller
$VAR_LIB_DIR/quarantine|750|mailbox-poller:mailbox-sanitizer
$VAR_LIB_DIR/staging|700|mailbox-sanitizer:mailbox-sanitizer
$VAR_LIB_DIR/released|750|mailbox-sanitizer:mailbox-readers
$VAR_LIB_DIR/rejected|700|mailbox-sanitizer:mailbox-sanitizer
$VAR_LIB_DIR/archive|700|mailbox-sanitizer:mailbox-sanitizer
$VAR_LIB_DIR/sanitizer-state|700|mailbox-sanitizer:mailbox-sanitizer
EOF
}

walk_children() {
  local action=$1 dir=$2 file_mode=$3 owner=$4 entry
  while IFS= read -r -d '' entry; do
    if [ -L "$entry" ]; then
      die "symlink not permitted: $entry"
    elif [ -d "$entry" ]; then
      "$action" "$entry" "700" "$owner"
    elif [ -f "$entry" ]; then
      "$action" "$entry" "$file_mode" "$owner"
    else
      die "unsupported file type: $entry"
    fi
  done < <(find "$dir" -mindepth 1 -print0)
}

run_action() {
  local action=$1 path mode owner
  [ ! -L "$ETC_DIR" ] || die "etc-dir must not be a symlink: $ETC_DIR"
  [ ! -L "$VAR_LIB_DIR" ] || die "var-lib-dir must not be a symlink: $VAR_LIB_DIR"

  while IFS='|' read -r path mode owner; do
    if [ "$action" = "apply_entry" ]; then
      mkdir -p "$path"
    fi
    "$action" "$path" "$mode" "$owner"
  done < <(dir_specs)

  if [ -e "$ETC_DIR/mail.env" ]; then
    "$action" "$ETC_DIR/mail.env" "600" "mailbox-poller:mailbox-poller"
  fi
  if [ -e "$ETC_DIR/allowlist.txt" ]; then
    "$action" "$ETC_DIR/allowlist.txt" "640" "root:mailbox-poller"
  fi

  local sub sub_owner fmode
  while IFS='|' read -r sub fmode sub_owner; do
    walk_children "$action" "$VAR_LIB_DIR/$sub" "$fmode" "$sub_owner"
  done <<EOF
state|600|mailbox-poller:mailbox-poller
quarantine|640|mailbox-poller:mailbox-sanitizer
staging|600|mailbox-sanitizer:mailbox-sanitizer
released|440|mailbox-sanitizer:mailbox-readers
rejected|600|mailbox-sanitizer:mailbox-sanitizer
archive|600|mailbox-sanitizer:mailbox-sanitizer
sanitizer-state|600|mailbox-sanitizer:mailbox-sanitizer
EOF
}

main() {
  local cmd=${1:-}
  case "$cmd" in
    -h|--help|help|"")
      usage
      [ -n "$cmd" ]
      exit 0
      ;;
    harden|verify)
      shift
      ;;
    *)
      die "unknown subcommand: $cmd"
      ;;
  esac

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --etc-dir)
        [ "$#" -ge 2 ] || die "--etc-dir requires an argument"
        ETC_DIR=$2
        shift 2
        ;;
      --var-lib-dir)
        [ "$#" -ge 2 ] || die "--var-lib-dir requires an argument"
        VAR_LIB_DIR=$2
        shift 2
        ;;
      --no-chown)
        NO_CHOWN=1
        shift
        ;;
      *)
        die "unknown option: $1"
        ;;
    esac
  done

  require_tools
  if [ "$cmd" = "harden" ]; then
    run_action apply_entry
  fi
  run_action verify_entry
}

main "$@"
