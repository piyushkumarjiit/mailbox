#!/usr/bin/env bash
# mailbox-gc.sh - 30-day retention GC, quarantine cleanup, and emergency-stop.

set -euo pipefail

VAR_LIB_DIR="${MAILBOX_VAR_LIB_DIR:-/var/lib/mailbox}"
RETENTION_DAYS="${MAILBOX_RETENTION_DAYS:-30}"
QUARANTINE_HOURS="${MAILBOX_QUARANTINE_HOURS:-24}"
DRY_RUN=0

UNITS=(
  mailbox-poll.timer
  mailbox-poll.service
  mailbox-sanitize.path
  mailbox-sanitize.timer
  mailbox-sanitize.service
)

usage() {
  cat <<'EOF'
Usage:
  mailbox-gc.sh gc [--days N] [--quarantine-hours H] [--var-lib-dir DIR] [--dry-run]
  mailbox-gc.sh emergency-stop [--dry-run]
EOF
}

die() {
  printf 'mailbox-gc.sh: %s\n' "$*" >&2
  exit 1
}

run_rm() {
  local f=$1
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] rm -f %s\n' "$f"
  else
    rm -f -- "$f"
  fi
}

cmd_gc() {
  local sub
  for sub in released rejected archive; do
    local dir="$VAR_LIB_DIR/$sub"
    if [ ! -d "$dir" ] || [ -L "$dir" ]; then
      continue
    fi
    while IFS= read -r -d '' f; do
      run_rm "$f"
    done < <(find "$dir" -maxdepth 1 -type f -mtime +"$RETENTION_DAYS" -print0 2>/dev/null)
  done

  local qdir="$VAR_LIB_DIR/quarantine"
  if [ -d "$qdir" ] && [ ! -L "$qdir" ]; then
    local mins=$((QUARANTINE_HOURS * 60))
    while IFS= read -r -d '' f; do
      run_rm "$f"
    done < <(find "$qdir" -maxdepth 1 -type f -name '*.json' -mmin +"$mins" -print0 2>/dev/null)

    while IFS= read -r -d '' f; do
      local base id
      base=$(basename "$f")
      id="${base%.json}"
      if [ -e "$VAR_LIB_DIR/released/$id.txt" ] || [ -e "$VAR_LIB_DIR/rejected/$id.json" ]; then
        run_rm "$f"
      fi
    done < <(find "$qdir" -maxdepth 1 -type f -name '*.json' -print0 2>/dev/null)
  fi
}

cmd_emergency_stop() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] systemctl disable --now %s\n' "${UNITS[*]}"
    return 0
  fi
  systemctl disable --now "${UNITS[@]}"
}

[ $# -ge 1 ] || { usage; exit 1; }
CMD=$1
shift

while [ $# -gt 0 ]; do
  case "$1" in
    --days)
      [ $# -ge 2 ] || die "--days requires a value"
      RETENTION_DAYS=$2; shift 2 ;;
    --quarantine-hours)
      [ $# -ge 2 ] || die "--quarantine-hours requires a value"
      QUARANTINE_HOURS=$2; shift 2 ;;
    --var-lib-dir)
      [ $# -ge 2 ] || die "--var-lib-dir requires a value"
      VAR_LIB_DIR=$2; shift 2 ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "unknown argument: $1" ;;
  esac
done

case "$CMD" in
  gc) cmd_gc ;;
  emergency-stop) cmd_emergency_stop ;;
  *) usage; exit 1 ;;
esac
