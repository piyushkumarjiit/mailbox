#!/usr/bin/env bash
# mailbox-netns.sh - Gmail-only ip netns + nftables + private /etc/hosts wrapper
# for mailbox-poller. Resolves imap.gmail.com on the host, permits only those
# global IPs on TCP 993, blocks DNS/loopback/RFC1918/link-local, drops privs
# via setpriv, and on exit flushes the allowed-IP sets (leaving the
# deny-by-default table in place) and removes the private hosts file.

set -euo pipefail

IMAP_HOST="${MAILBOX_IMAP_HOST:-imap.gmail.com}"
NETNS_NAME="${MAILBOX_NETNS:-mailbox-gmail}"
POLLER_USER="${MAILBOX_POLLER_USER:-mailbox-poller}"
DRY_RUN=0
TMP_HOSTS=""

usage() {
  cat <<'EOF'
Usage:
  mailbox-netns.sh render-nft [--host HOST]
  mailbox-netns.sh render-hosts [--host HOST]
  mailbox-netns.sh run [--dry-run] [--host HOST] [--netns NAME] [--user USER] -- <cmd...>
EOF
}

die() {
  printf 'mailbox-netns.sh: %s\n' "$*" >&2
  exit 1
}

resolve_ips() {
  local host=$1
  python3 - "$host" "${MAILBOX_RESOLVED_IPS:-}" <<'PY'
import ipaddress
import socket
import sys

host = sys.argv[1]
override = sys.argv[2].strip()

if override:
    candidates = [x.strip() for x in override.replace(",", " ").split() if x.strip()]
else:
    infos = socket.getaddrinfo(host, 993, type=socket.SOCK_STREAM)
    candidates = [info[4][0].split("%", 1)[0] for info in infos]

v4: list[str] = []
v6: list[str] = []
for raw in candidates:
    addr = ipaddress.ip_address(raw)
    if not addr.is_global or addr.is_multicast:
        raise SystemExit(f"refusing non-global resolved IP: {raw}")
    s = str(addr)
    if addr.version == 4 and s not in v4:
        v4.append(s)
    elif addr.version == 6 and s not in v6:
        v6.append(s)

if not v4 and not v6:
    raise SystemExit(f"no global A/AAAA records resolved for {host}")

print("V4=" + ",".join(v4))
print("V6=" + ",".join(v6))
PY
}

render_nft_ruleset() {
  local v4=$1 v6=$2
  cat <<'EOF'
table inet mailbox_egress
delete table inet mailbox_egress
table inet mailbox_egress {
EOF
  if [ -n "$v4" ]; then
    printf '  set allowed_v4 {\n    type ipv4_addr\n    elements = { %s }\n  }\n' "$v4"
  fi
  if [ -n "$v6" ]; then
    printf '  set allowed_v6 {\n    type ipv6_addr\n    elements = { %s }\n  }\n' "$v6"
  fi
  cat <<'EOF'
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
  chain output {
    type filter hook output priority 0; policy drop;
    ct state established,related accept
    meta l4proto { tcp, udp } th dport 53 drop
    ip daddr 127.0.0.0/8 drop
    ip6 daddr ::1/128 drop
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    ip daddr 169.254.0.0/16 drop
    ip6 daddr { fc00::/7, fe80::/10 } drop
EOF
  if [ -n "$v4" ]; then
    printf '    tcp dport 993 ip daddr @allowed_v4 accept\n'
  fi
  if [ -n "$v6" ]; then
    printf '    tcp dport 993 ip6 daddr @allowed_v6 accept\n'
  fi
  cat <<'EOF'
    drop
  }
}
EOF
}

render_private_hosts() {
  local host=$1 v4=$2 v6=$3 ip
  local IFS=','
  for ip in $v4; do
    [ -n "$ip" ] && printf '%s %s\n' "$ip" "$host"
  done
  for ip in $v6; do
    [ -n "$ip" ] && printf '%s %s\n' "$ip" "$host"
  done
}

run_wrapped() {
  local v4=$1 v6=$2
  shift 2
  [ "$#" -gt 0 ] || die "run requires a command after --"

  local ruleset hosts_content
  ruleset=$(render_nft_ruleset "$v4" "$v6")
  hosts_content=$(render_private_hosts "$IMAP_HOST" "$v4" "$v6")

  if [ "$DRY_RUN" -eq 1 ]; then
    printf '# --- nftables (%s) ---\n%s\n' "$NETNS_NAME" "$ruleset"
    printf '# --- /etc/hosts (ro bind) ---\n%s\n' "$hosts_content"
    printf '# --- exec ---\n'
    printf 'ip netns exec %q unshare --mount --propagation private ... setpriv %q --' \
      "$NETNS_NAME" "$POLLER_USER"
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi

  [ "$(id -u)" -eq 0 ] || die "must run as root (or use --dry-run)"
  local tool
  for tool in ip nft unshare mount setpriv id; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
  done
  ip netns list | awk '{print $1}' | grep -Fxq "$NETNS_NAME" \
    || die "network namespace does not exist: $NETNS_NAME"

  local uid gid
  uid=$(id -u "$POLLER_USER") || die "unknown user: $POLLER_USER"
  gid=$(id -g "$POLLER_USER") || die "unknown group for user: $POLLER_USER"
  TMP_HOSTS=$(mktemp "${TMPDIR:-/tmp}/mailbox-hosts.XXXXXX")
  printf '%s\n' "$hosts_content" > "$TMP_HOSTS"
  chmod 0444 "$TMP_HOSTS"

  cleanup() {
    ip netns exec "$NETNS_NAME" nft flush set inet mailbox_egress allowed_v4 >/dev/null 2>&1 || true
    ip netns exec "$NETNS_NAME" nft flush set inet mailbox_egress allowed_v6 >/dev/null 2>&1 || true
    if [ -n "${TMP_HOSTS:-}" ]; then
      rm -f "$TMP_HOSTS"
      TMP_HOSTS=""
    fi
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  printf '%s\n' "$ruleset" | ip netns exec "$NETNS_NAME" nft -f -

  # shellcheck disable=SC2016
  ip netns exec "$NETNS_NAME" \
    unshare --mount --propagation private \
    sh -eu -c '
      hosts_file=$1; uid=$2; gid=$3; shift 3
      mount --bind "$hosts_file" /etc/hosts
      mount -o remount,ro,bind /etc/hosts
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs -- "$@"
    ' _ "$TMP_HOSTS" "$uid" "$gid" "$@"
}

main() {
  local cmd=${1:-}
  case "$cmd" in
    -h|--help|help|"")
      usage
      [ -n "$cmd" ]
      exit 0
      ;;
    render-nft|render-hosts|run)
      shift
      ;;
    *)
      die "unknown subcommand: $cmd"
      ;;
  esac

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --host)
        [ "$#" -ge 2 ] || die "--host requires an argument"
        IMAP_HOST=$2
        shift 2
        ;;
      --netns)
        [ "$#" -ge 2 ] || die "--netns requires an argument"
        NETNS_NAME=$2
        shift 2
        ;;
      --user)
        [ "$#" -ge 2 ] || die "--user requires an argument"
        POLLER_USER=$2
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --)
        shift
        break
        ;;
      *)
        die "unknown option: $1"
        ;;
    esac
  done

  local resolved v4="" v6="" line
  resolved=$(resolve_ips "$IMAP_HOST")
  while IFS= read -r line; do
    case "$line" in
      V4=*) v4=${line#V4=} ;;
      V6=*) v6=${line#V6=} ;;
    esac
  done <<<"$resolved"

  case "$cmd" in
    render-nft)
      render_nft_ruleset "$v4" "$v6"
      ;;
    render-hosts)
      render_private_hosts "$IMAP_HOST" "$v4" "$v6"
      ;;
    run)
      run_wrapped "$v4" "$v6" "$@"
      ;;
  esac
}

main "$@"
