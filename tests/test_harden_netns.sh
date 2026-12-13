#!/usr/bin/env bash
# Behavior tests for PR 2: ACL hardening (mailbox-harden.sh) and Gmail-only
# netns/nftables wrapper (mailbox-netns.sh). Runs without root or real Gmail.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
HARDEN_SH="$ROOT/scripts/mailbox-harden.sh"
NETNS_SH="$ROOT/scripts/mailbox-netns.sh"

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/mailbox-pr2-test.XXXXXX")
trap 'rm -rf "$TMP_ROOT"' EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

assert_contains() {
  local haystack=$1 needle=$2 msg=$3
  case "$haystack" in
    *"$needle"*) ;;
    *) fail "$msg (missing: $needle)" ;;
  esac
}

test_harden_and_verify() {
  if ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1; then
    echo "skip: test_harden_and_verify (setfacl/getfacl not found)"
    return 0
  fi

  local parent="$TMP_ROOT/parent"
  local etc_dir="$parent/etc-mailbox"
  local var_dir="$parent/var-lib-mailbox"
  mkdir -p "$parent" "$etc_dir" "$var_dir/quarantine" "$var_dir/released" "$var_dir/state"
  chmod 2775 "$parent" "$etc_dir" "$var_dir/quarantine"
  setfacl -m "o::r-x,d:o::r-x" "$parent"
  setfacl -m "o::r-x,d:o::r-x" "$var_dir/quarantine"

  printf 'FM_MAIL_USER=test@gmail.com\n' > "$etc_dir/mail.env"
  printf 'alice@gmail.com\n' > "$etc_dir/allowlist.txt"
  printf '{"id":"abc"}\n' > "$var_dir/quarantine/abc.json"
  printf 'hello\n' > "$var_dir/released/abc.txt"
  printf 'uid=1\n' > "$var_dir/state/cursor"
  chmod 0644 "$etc_dir/mail.env" "$etc_dir/allowlist.txt" "$var_dir/released/abc.txt"

  "$HARDEN_SH" harden --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown \
    || fail "harden should succeed"
  "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown \
    || fail "verify should pass after harden"

  [ "$(stat -c '%a' "$etc_dir")" = "750" ] || fail "etc_dir mode must be 750"
  [ "$(stat -c '%a' "$etc_dir/mail.env")" = "600" ] || fail "mail.env mode must be 600"
  [ "$(stat -c '%a' "$etc_dir/allowlist.txt")" = "640" ] || fail "allowlist mode must be 640"
  [ "$(stat -c '%a' "$var_dir")" = "755" ] || fail "var_dir mode must be 755"
  [ "$(stat -c '%a' "$var_dir/quarantine")" = "2750" ] || fail "quarantine mode must be 2750 (setgid)"
  [ "$(stat -c '%a' "$var_dir/quarantine/abc.json")" = "640" ] || fail "quarantine bundle must be 640"
  [ "$(stat -c '%a' "$var_dir/released")" = "2750" ] || fail "released mode must be 2750 (setgid)"
  [ "$(stat -c '%a' "$var_dir/released/abc.txt")" = "440" ] || fail "released file must be 440"
  [ "$(stat -c '%a' "$var_dir/state")" = "700" ] || fail "state mode must be 700 (setgid cleared)"
  [ "$(stat -c '%a' "$var_dir/state/cursor")" = "600" ] || fail "state file must be 600"

  # Parent ACLs/mode outside mailbox roots must remain untouched.
  assert_contains "$(getfacl -p "$parent")" "default:other::r-x" "must not strip parent ACLs"
  [ "$(stat -c '%a' "$parent")" = "2775" ] || fail "must not alter parent mode"

  # Fail-closed checks: permissive mode, extra ACL, symlink, hardlink.
  chmod 0644 "$etc_dir/mail.env"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject 0644 mail.env"
  fi
  chmod 0600 "$etc_dir/mail.env"

  setfacl -m "d:o::r--" "$var_dir/state"
  [ "$(stat -c '%a' "$var_dir/state")" = "700" ] || fail "default ACL must leave mode 700"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject surviving default ACL"
  fi
  setfacl -b "$var_dir/state" && chmod 0700 "$var_dir/state"

  ln -s "$TMP_ROOT/nonexistent" "$etc_dir/dangling"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject dangling symlink in etc_dir"
  fi
  rm -f "$etc_dir/dangling"

  printf 'extra\n' > "$etc_dir/extra.txt"
  chmod 0644 "$etc_dir/extra.txt"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject permissive extra file in etc_dir"
  fi
  rm -f "$etc_dir/extra.txt"

  mv "$etc_dir/mail.env" "$TMP_ROOT/mail.env.bak"
  mkdir -m 0600 "$etc_dir/mail.env"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject non-regular mail.env"
  fi
  rmdir "$etc_dir/mail.env"
  mv "$TMP_ROOT/mail.env.bak" "$etc_dir/mail.env"

  ln -s "$etc_dir/mail.env" "$var_dir/released/link.txt"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject symlink"
  fi
  rm -f "$var_dir/released/link.txt"

  ln "$var_dir/released/abc.txt" "$var_dir/released/hard.txt"
  if "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown 2>/dev/null; then
    fail "verify must reject hardlink (nlink != 1)"
  fi
  rm -f "$var_dir/released/hard.txt"

  "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown \
    || fail "verify should pass again once violations are removed"

  # Trailing slashes must not bypass mail.env 0600 or root symlink checks.
  chmod 0644 "$etc_dir/mail.env"
  "$HARDEN_SH" harden --etc-dir "$etc_dir/" --var-lib-dir "$var_dir/" --no-chown \
    || fail "harden with trailing slashes should succeed"
  [ "$(stat -c '%a' "$etc_dir/mail.env")" = "600" ] \
    || fail "mail.env mode must be 600 even with trailing slash"
  "$HARDEN_SH" verify --etc-dir "$etc_dir" --var-lib-dir "$var_dir" --no-chown \
    || fail "verify without trailing slash must pass after trailing-slash harden"

  ln -s "$etc_dir" "$TMP_ROOT/etc-link"
  if "$HARDEN_SH" verify --etc-dir "$TMP_ROOT/etc-link/" --var-lib-dir "$var_dir/" --no-chown 2>/dev/null; then
    fail "verify must reject symlinked etc-dir even with trailing slash"
  fi
  rm -f "$TMP_ROOT/etc-link"
}

test_netns_wrapper() {
  local nft_out hosts_out dry_out
  export MAILBOX_RESOLVED_IPS="142.250.190.109,2607:f8b0:4005:80b::2005"

  nft_out=$("$NETNS_SH" render-nft)
  assert_contains "$nft_out" "142.250.190.109" "nftables must include resolved IPv4"
  assert_contains "$nft_out" "2607:f8b0:4005:80b::2005" "nftables must include resolved IPv6"
  assert_contains "$nft_out" "meta l4proto { tcp, udp } th dport 53 drop" "nftables must block DNS"
  assert_contains "$nft_out" "ip daddr 127.0.0.0/8 drop" "nftables must block IPv4 loopback"
  assert_contains "$nft_out" "ip6 daddr ::1/128 drop" "nftables must block IPv6 loopback"
  assert_contains "$nft_out" "169.254.0.0/16 drop" "nftables must block metadata/link-local"
  assert_contains "$nft_out" "tcp dport 993 ip daddr @allowed_v4 accept" "nftables must allow 993 v4"
  assert_contains "$nft_out" "tcp dport 993 ip6 daddr @allowed_v6 accept" "nftables must allow 993 v6"

  hosts_out=$("$NETNS_SH" render-hosts)
  assert_contains "$hosts_out" "142.250.190.109 imap.gmail.com" "hosts must map IPv4"
  assert_contains "$hosts_out" "2607:f8b0:4005:80b::2005 imap.gmail.com" "hosts must map IPv6"

  dry_out=$("$NETNS_SH" run --dry-run -- /usr/bin/python3 -m mailbox_intake.poller)
  assert_contains "$dry_out" "ip netns exec mailbox-gmail" "dry-run must target mailbox-gmail netns"
  assert_contains "$dry_out" "setpriv mailbox-poller" "dry-run must drop privs to mailbox-poller"

  local setup_out
  setup_out=$("$NETNS_SH" setup --dry-run --uplink eth0)
  assert_contains "$setup_out" "ip netns add mailbox-gmail" "setup must create mailbox-gmail netns"
  assert_contains "$setup_out" "table ip mailbox_nat" "setup must configure NAT"
  assert_contains "$setup_out" "table inet mailbox_egress" "setup must install deny-by-default egress table"
  assert_contains "$setup_out" "-i veth-mbx-host -o eth0 -s 10.200.200.2 -p tcp --dport 993 -j ACCEPT" "setup must allow outbound TCP 993 from netns"
  assert_contains "$setup_out" "-i eth0 -o veth-mbx-host -d 10.200.200.2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "setup must allow established/related return traffic"

  local setup_custom_out
  setup_custom_out=$("$NETNS_SH" setup --dry-run --uplink ens3 --ns-cidr 10.201.0.2/30)
  assert_contains "$setup_custom_out" "-i veth-mbx-host -o ens3 -s 10.201.0.2 -p tcp --dport 993 -j ACCEPT" "setup must respect custom uplink and ns-cidr"
  assert_contains "$setup_custom_out" "-i ens3 -o veth-mbx-host -d 10.201.0.2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "setup must respect custom uplink and ns-cidr for return rule"

  local teardown_out
  teardown_out=$("$NETNS_SH" teardown --dry-run --uplink eth0)
  assert_contains "$teardown_out" "iptables -D" "teardown must delete forward rules"
  assert_contains "$teardown_out" "-i veth-mbx-host -o eth0 -s 10.200.200.2 -p tcp --dport 993 -j ACCEPT" "teardown must remove outbound TCP 993 rule"
  assert_contains "$teardown_out" "-i eth0 -o veth-mbx-host -d 10.200.200.2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "teardown must remove return traffic rule"
  assert_contains "$teardown_out" "nft delete table ip mailbox_nat" "teardown must remove mailbox_nat table"
  assert_contains "$teardown_out" "ip link del veth-mbx-host" "teardown must remove veth link"
  assert_contains "$teardown_out" "ip netns del mailbox-gmail" "teardown must remove mailbox-gmail netns"

  # Reject poisoned / non-global IPs.
  local bad_ip
  for bad_ip in "127.0.0.1" "10.0.0.1" "172.16.0.1" "192.168.1.1" "169.254.169.254" "::1" "fe80::1"; do
    if MAILBOX_RESOLVED_IPS="$bad_ip" "$NETNS_SH" render-nft >/dev/null 2>&1; then
      fail "must reject non-global IP: $bad_ip"
    fi
  done

  if [ "$(id -u)" -ne 0 ]; then
    if "$NETNS_SH" run -- /bin/true 2>/dev/null; then
      fail "non-dry-run must fail when not root"
    fi
  fi
}

test_harden_and_verify
test_netns_wrapper
printf 'PASS: test_harden_netns.sh\n'
