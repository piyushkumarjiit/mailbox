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
VETH_HOST="${MAILBOX_VETH_HOST:-veth-mbx-host}"
VETH_NS="${MAILBOX_VETH_NS:-veth-mbx-ns}"
HOST_CIDR="${MAILBOX_NETNS_HOST_CIDR:-10.200.200.1/30}"
NS_CIDR="${MAILBOX_NETNS_NS_CIDR:-10.200.200.2/30}"
UPLINK_IFACE="${MAILBOX_UPLINK_IFACE:-}"
DRY_RUN=0
TMP_HOSTS=""

usage() {
  cat <<'EOF'
Usage:
  mailbox-netns.sh setup [--dry-run] [--netns NAME] [--uplink IFACE] [--host-cidr CIDR] [--ns-cidr CIDR]
  mailbox-netns.sh teardown [--dry-run] [--netns NAME] [--uplink IFACE] [--ns-cidr CIDR]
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

detect_fwd_chain() {
  if iptables -n -L DOCKER-USER >/dev/null 2>&1; then
    printf 'DOCKER-USER\n'
  else
    printf 'FORWARD\n'
  fi
}

ensure_forward_rules() {
  local uplink=$1 ns_ip=$2 fwd_chain
  fwd_chain=$(detect_fwd_chain)
  if ! iptables -C "$fwd_chain" -i "$uplink" -o "$VETH_HOST" -d "$ns_ip" \
    -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then
    iptables -I "$fwd_chain" 1 -i "$uplink" -o "$VETH_HOST" -d "$ns_ip" \
      -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  fi
  if ! iptables -C "$fwd_chain" -i "$VETH_HOST" -o "$uplink" -s "$ns_ip" \
    -p tcp --dport 993 -j ACCEPT 2>/dev/null; then
    iptables -I "$fwd_chain" 1 -i "$VETH_HOST" -o "$uplink" -s "$ns_ip" \
      -p tcp --dport 993 -j ACCEPT
  fi
}

remove_forward_rules() {
  local uplink=$1 ns_ip=$2 chain
  for chain in DOCKER-USER FORWARD; do
    iptables -n -L "$chain" >/dev/null 2>&1 || continue
    while iptables -C "$chain" -i "$VETH_HOST" -o "$uplink" -s "$ns_ip" \
      -p tcp --dport 993 -j ACCEPT 2>/dev/null; do
      iptables -D "$chain" -i "$VETH_HOST" -o "$uplink" -s "$ns_ip" \
        -p tcp --dport 993 -j ACCEPT
    done
    while iptables -C "$chain" -i "$uplink" -o "$VETH_HOST" -d "$ns_ip" \
      -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do
      iptables -D "$chain" -i "$uplink" -o "$VETH_HOST" -d "$ns_ip" \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    done
  done
}

setup_netns() {
  local host_ip=${HOST_CIDR%/*}
  local ns_ip=${NS_CIDR%/*}
  local uplink=${UPLINK_IFACE:-}
  local base_ruleset nat_ruleset
  base_ruleset=$(render_nft_ruleset "" "")

  if [ "$DRY_RUN" -eq 1 ]; then
    [ -n "$uplink" ] || uplink="<default-uplink>"
    nat_ruleset=$(cat <<EOF
table ip mailbox_nat
delete table ip mailbox_nat
table ip mailbox_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $ns_ip oifname "$uplink" masquerade
  }
}
EOF
)
    printf 'ip netns add %q\n' "$NETNS_NAME"
    printf 'ip link add %q type veth peer name %q\n' "$VETH_HOST" "$VETH_NS"
    printf 'ip link set %q netns %q\n' "$VETH_NS" "$NETNS_NAME"
    printf 'ip addr replace %q dev %q && ip link set %q up\n' "$HOST_CIDR" "$VETH_HOST" "$VETH_HOST"
    printf 'ip -n %q addr replace %q dev %q && ip -n %q link set %q up\n' \
      "$NETNS_NAME" "$NS_CIDR" "$VETH_NS" "$NETNS_NAME" "$VETH_NS"
    printf 'ip -n %q route replace default via %q\n' "$NETNS_NAME" "$host_ip"
    printf 'sysctl -q -w net.ipv4.ip_forward=1\n'
    printf '# --- host nat ---\n%s\n' "$nat_ruleset"
    printf '# --- host forward (DOCKER-USER if present, else FORWARD) ---\n'
    printf 'iptables -I <fwd-chain> 1 -i %q -o %q -s %q -p tcp --dport 993 -j ACCEPT\n' \
      "$VETH_HOST" "$uplink" "$ns_ip"
    printf 'iptables -I <fwd-chain> 1 -i %q -o %q -d %q -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' \
      "$uplink" "$VETH_HOST" "$ns_ip"
    printf '# --- netns deny-by-default (%s) ---\n%s\n' "$NETNS_NAME" "$base_ruleset"
    return 0
  fi

  [ "$(id -u)" -eq 0 ] || die "must run as root (or use --dry-run)"
  local tool
  for tool in ip nft iptables sysctl awk; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
  done

  if [ -z "$uplink" ]; then
    uplink=$(ip route show default | awk '/^default/ {print $5; exit}')
    [ -n "$uplink" ] || die "unable to determine default uplink interface; pass --uplink"
  fi

  if ! ip netns list | awk '{print $1}' | grep -Fxq "$NETNS_NAME"; then
    ip netns add "$NETNS_NAME"
  fi
  if ! ip link show dev "$VETH_HOST" >/dev/null 2>&1; then
    ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
  fi
  if ip link show dev "$VETH_NS" >/dev/null 2>&1; then
    ip link set "$VETH_NS" netns "$NETNS_NAME"
  fi
  ip addr replace "$HOST_CIDR" dev "$VETH_HOST"
  ip link set "$VETH_HOST" up
  ip -n "$NETNS_NAME" addr replace "$NS_CIDR" dev "$VETH_NS"
  ip -n "$NETNS_NAME" link set "$VETH_NS" up
  ip -n "$NETNS_NAME" route replace default via "$host_ip"
  sysctl -q -w net.ipv4.ip_forward=1

  nft -f - <<EOF
table ip mailbox_nat
delete table ip mailbox_nat
table ip mailbox_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $ns_ip oifname "$uplink" masquerade
  }
}
EOF
  ensure_forward_rules "$uplink" "$ns_ip"
  printf '%s\n' "$base_ruleset" | ip netns exec "$NETNS_NAME" nft -f -
}

teardown_netns() {
  local ns_ip=${NS_CIDR%/*}
  local uplink=${UPLINK_IFACE:-}

  if [ "$DRY_RUN" -eq 1 ]; then
    [ -n "$uplink" ] || uplink="<default-uplink>"
    printf 'iptables -D <fwd-chain> -i %q -o %q -s %q -p tcp --dport 993 -j ACCEPT\n' \
      "$VETH_HOST" "$uplink" "$ns_ip"
    printf 'iptables -D <fwd-chain> -i %q -o %q -d %q -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n' \
      "$uplink" "$VETH_HOST" "$ns_ip"
    printf 'nft delete table ip mailbox_nat\n'
    printf 'ip link del %q\n' "$VETH_HOST"
    printf 'ip netns del %q\n' "$NETNS_NAME"
    return 0
  fi

  [ "$(id -u)" -eq 0 ] || die "must run as root (or use --dry-run)"
  local tool
  for tool in ip nft awk; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
  done

  if [ -z "$uplink" ]; then
    uplink=$(ip route show default | awk '/^default/ {print $5; exit}')
  fi
  if [ -n "$uplink" ] && command -v iptables >/dev/null 2>&1; then
    remove_forward_rules "$uplink" "$ns_ip"
  fi
  nft delete table ip mailbox_nat >/dev/null 2>&1 || true
  if ip link show dev "$VETH_HOST" >/dev/null 2>&1; then
    ip link del "$VETH_HOST"
  fi
  if ip netns list | awk '{print $1}' | grep -Fxq "$NETNS_NAME"; then
    ip netns del "$NETNS_NAME"
  fi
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
    setup|teardown|render-nft|render-hosts|run)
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
      --uplink)
        [ "$#" -ge 2 ] || die "--uplink requires an argument"
        UPLINK_IFACE=$2
        shift 2
        ;;
      --host-cidr)
        [ "$#" -ge 2 ] || die "--host-cidr requires an argument"
        HOST_CIDR=$2
        shift 2
        ;;
      --ns-cidr)
        [ "$#" -ge 2 ] || die "--ns-cidr requires an argument"
        NS_CIDR=$2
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

  if [ "$cmd" = "setup" ]; then
    setup_netns
    return 0
  fi
  if [ "$cmd" = "teardown" ]; then
    teardown_netns
    return 0
  fi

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
