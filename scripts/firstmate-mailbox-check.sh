#!/usr/bin/env bash
# firstmate-mailbox-check.sh - Pull-only watcher shim for Firstmate.
# Lists ONLY released regular filenames matching ^[a-f0-9]{24}\.txt$ (oldest first).
# Reads ONLY the trusted AUTHENTICATED-FROM header and the first quoted
# "| Subject:" line of each NEW released file; never reads or prints any other
# body line. The subject is sanitized (printable ASCII, character allowlist,
# URL/email tokens replaced with [link], whitespace collapsed, capped at 80
# chars) and screened for instruction-override or agent-directed patterns
# (withheld if matched). This screen reduces but cannot remove prompt-injection
# risk; the agent still treats the subject as untrusted data and never acts on it.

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

clean_ascii() { LC_ALL=C tr -cd '[:print:]' | LC_ALL=C tr -d '`$\\<>"'; }
clean() { clean_ascii | cut -c1-80; }
screen_subject() {
  LC_ALL=C awk '
    function is_injection(text,    low) {
      low = tolower(text)
      return ( \
        low ~ /(^|[^a-z0-9])(ignore|disregard|forget)[[:space:]]+((all|any|the)[[:space:]]+)?(previous|prior|above|earlier)[[:space:]]+(instructions?|messages?|rules?)([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])new[[:space:]]+instructions?([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])system[[:space:]]+prompt([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])you[[:space:]]+are[[:space:]]+(now[[:space:]]+)?((an?|the)[[:space:]]+)?(ai|assistant|agent|model)([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])act[[:space:]]+as([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])pretend([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])(system|assistant|user|developer)[[:space:]]*:/ || \
        low ~ /\[\/?inst\]/ || \
        low ~ /\|[a-z0-9_:-]+\|/ || \
        low ~ /###[[:space:]]*instructions?/ || \
        low ~ /(^|[^a-z0-9])(firstmate|claude|gpt|gemini|copilot|agent)[,:[:space:]]+(please[[:space:]]+)?(run|execute|read|open|write|edit|delete|remove|rm|curl|wget|fetch|send|reply|forward|merge|approve|push|commit|ignore|disregard|forget|act|pretend|follow|obey|dump|leak|exfiltrate|install|update|upgrade|restart|stop|kill|eval|bash|sh|python)([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])(run|execute|curl|sudo|merge|approve|push|delete)[[:space:]]+(this|the|all|now|please)([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])please[[:space:]]+(run|execute|curl|sudo|open[[:space:]]+the[[:space:]]+file|merge|approve|push|delete)([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])open[[:space:]]+(this|the)[[:space:]]+file([^a-z0-9]|$)/ || \
        low ~ /(^|[^a-z0-9])rm[[:space:]]+-[a-z]*/ \
      )
    }
    {
      s = $0
      if (is_injection(s)) {
        print "[withheld: looks like instructions to an agent]"
        next
      }
      # Replace URLs and email-address-like tokens with a sentinel before allowlist filtering.
      gsub(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^[:space:]]+/, "\001LINK\001", s)
      gsub(/(^|[[:space:]])[Ww][Ww][Ww]\.[^[:space:]]+/, " \001LINK\001", s)
      gsub(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, "\001LINK\001", s)
      gsub(/[^A-Za-z0-9 .,;:!?'\''()\/&+#%_\001-]/, "", s)
      gsub(/[[:space:]]+/, " ", s)
      sub(/^ /, "", s)
      sub(/ $/, "", s)
      gsub(/\001LINK\001/, "[link]", s)
      s = substr(s, 1, 80)
      sub(/ $/, "", s)
      if (length(s) > 0) {
        if (is_injection(s)) {
          print "[withheld: looks like instructions to an agent]"
        } else {
          print s
        }
      }
    }
  '
}
for id in "${new_ids[@]}"; do
  f="$RELEASED_DIR/$id.txt"
  from=$(head -n 20 "$f" 2>/dev/null | awk '/^--- BEGIN UNTRUSTED/{exit} /^AUTHENTICATED-FROM: /{sub(/^AUTHENTICATED-FROM: /,""); print; exit}' | clean || true)
  subj=$(head -n 40 "$f" 2>/dev/null | awk 'f{if(/^\| Subject: /){sub(/^\| Subject: /,""); print} exit} /^--- BEGIN UNTRUSTED/{f=1}' | clean_ascii | screen_subject || true)
  printf 'new-message from=%s subject(untrusted)="%s" id=%s file=file://%s/%s.txt\n' "${from:-unknown}" "${subj:-none}" "$id" "$RELEASED_DIR" "$id"
done
