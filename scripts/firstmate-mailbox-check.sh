#!/usr/bin/env bash
# firstmate-mailbox-check.sh - Pull-only watcher shim for Firstmate.
# Lists ONLY released regular filenames matching ^[a-f0-9]{24}\.txt$ (oldest first).
# Reads ONLY the trusted AUTHENTICATED-FROM header and the first quoted
# "| Subject:" line (sanitized to printable ASCII, capped at 80 chars) of each
# NEW released file; never reads or prints any other body line.

set -euo pipefail

RELEASED_DIR="${MAILBOX_RELEASED_DIR:-/var/lib/mailbox/released}"
FM_STATE_DIR="${FM_HOME:-/home/agentic/firstmate}/state"
NOTIFIED_FILE="${MAILBOX_NOTIFIED_FILE:-$FM_STATE_DIR/.mailbox-notified}"
ERR_STAMP="${MAILBOX_ERR_STAMP:-$FM_STATE_DIR/.mailbox-err-ts}"
MAX_BATCH="${MAILBOX_MAX_BATCH:-5}"

emit_unavailable() {
  local now last=0
  now=$(date +%s)
  if [ -f "$ERR_STAMP" ] && [ ! -L "$ERR_STAMP" ]; then
    last=$(tr -dc '0-9' <"$ERR_STAMP" 2>/dev/null || printf '0')
    [ -n "$last" ] || last=0
  fi
  if [ $((now - last)) -ge 3600 ]; then
    local stamp_dir tmp
    stamp_dir=$(dirname "$ERR_STAMP")
    if [ -d "$stamp_dir" ] && [ -w "$stamp_dir" ]; then
      tmp=$(mktemp "$stamp_dir/.mailbox-err.XXXXXX" 2>/dev/null || true)
      if [ -n "$tmp" ]; then
        printf '%s\n' "$now" >"$tmp"
        chmod 0600 "$tmp"
        mv -f "$tmp" "$ERR_STAMP"
      fi
    fi
    printf 'ERR_MAILBOX_DIR_UNAVAILABLE\n'
  fi
  exit 0
}

if [ ! -d "$RELEASED_DIR" ] || [ -L "$RELEASED_DIR" ] || [ ! -r "$RELEASED_DIR" ] || [ ! -x "$RELEASED_DIR" ]; then
  emit_unavailable
fi

state_dir=$(dirname "$NOTIFIED_FILE")
mkdir -p "$state_dir"
if [ -L "$NOTIFIED_FILE" ]; then
  exit 0
fi

# Collect regular non-symlink files matching ^[a-f0-9]{24}\.txt$, oldest first.
candidates=$(find "$RELEASED_DIR" -maxdepth 1 -type f -regextype posix-extended \
  -regex '.*/[a-f0-9]{24}\.txt' -printf '%T@ %f\n' 2>/dev/null | sort -n | awk '{print $2}') || emit_unavailable

[ -n "$candidates" ] || exit 0

new_ids=()
count=0
while IFS= read -r fname; do
  [ -n "$fname" ] || continue
  id="${fname%.txt}"
  if [[ ! "$id" =~ ^[a-f0-9]{24}$ ]]; then
    continue
  fi
  if [ -f "$NOTIFIED_FILE" ] && grep -qxF "$id" "$NOTIFIED_FILE" 2>/dev/null; then
    continue
  fi
  new_ids+=("$id")
  count=$((count + 1))
  if [ "$count" -ge "$MAX_BATCH" ]; then
    break
  fi
done <<<"$candidates"

[ "${#new_ids[@]}" -gt 0 ] || exit 0

tmp_notified=$(mktemp "$state_dir/.mailbox-notified.XXXXXX")
if [ -f "$NOTIFIED_FILE" ]; then
  cat "$NOTIFIED_FILE" >"$tmp_notified"
fi
for id in "${new_ids[@]}"; do
  printf '%s\n' "$id" >>"$tmp_notified"
done
chmod 0600 "$tmp_notified"
mv -f "$tmp_notified" "$NOTIFIED_FILE"

clean() { LC_ALL=C tr -cd '[:print:]' | LC_ALL=C tr -d '`$\\<>"' | cut -c1-80; }
for id in "${new_ids[@]}"; do
  f="$RELEASED_DIR/$id.txt"
  from=$(head -n 20 "$f" 2>/dev/null | awk '/^--- BEGIN UNTRUSTED/{exit} /^AUTHENTICATED-FROM: /{sub(/^AUTHENTICATED-FROM: /,""); print; exit}' | clean || true)
  subj=$(head -n 40 "$f" 2>/dev/null | awk 'f{if(/^\| Subject: /){sub(/^\| Subject: /,""); print} exit} /^--- BEGIN UNTRUSTED/{f=1}' | clean || true)
  printf 'new-message from=%s subject(untrusted)="%s" id=%s file=file://%s/%s.txt\n' "${from:-unknown}" "${subj:-none}" "$id" "$RELEASED_DIR" "$id"
done
