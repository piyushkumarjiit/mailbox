# Host Setup Guide (`mailbox` v1)

## 1. Create OS users and groups
```bash
sudo groupadd --system mailbox-readers
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mailbox-poller
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mailbox-sanitizer
sudo usermod -aG mailbox-readers agentic
sudo usermod -aG mailbox-readers "$USER"
```

## 2. Install repository and harden directories
```bash
sudo mkdir -p /opt/mailbox
sudo cp -a src scripts systemd /opt/mailbox/
sudo /opt/mailbox/scripts/mailbox-harden.sh harden
```

## 3. Configure Gmail and secrets
1. Create a dedicated `@gmail.com` account with 2-Step Verification and one 16-char App Password.
2. In Gmail settings: enable IMAP, disable Conversation View, create label `Quarantine`, and add one negative exact-sender filter (`-{from:"alice@gmail.com"}`) -> Skip Inbox + Apply label `Quarantine`.
3. Populate `/etc/mailbox/mail.env` (`0600 mailbox-poller:mailbox-poller`) and `/etc/mailbox/allowlist.txt` (`0640 root:mailbox-poller`), then re-run `sudo /opt/mailbox/scripts/mailbox-harden.sh verify`.

## 4. Create the isolated network namespace (`mailbox-gmail`)
```bash
sudo /opt/mailbox/scripts/mailbox-netns.sh setup
```
This creates `mailbox-gmail`, wires a veth pair with host NAT, adds narrow host `iptables` forward-allow rules (in `DOCKER-USER` if present, otherwise `FORWARD`) permitting outbound TCP 993 from the namespace to the default uplink plus established/related return traffic (so Docker/ufw `FORWARD` `DROP` policies do not block Gmail IMAP), and installs the deny-by-default `nftables` policy inside the namespace (egress is restricted to resolved `imap.gmail.com:993` IPs during each poll).

To remove the namespace, veth pair, NAT table, and host forward-allow rules:
```bash
sudo /opt/mailbox/scripts/mailbox-netns.sh teardown
```

## 5. Install systemd units
```bash
sudo cp /opt/mailbox/systemd/mailbox-*.{service,timer,path} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mailbox-netns.service mailbox-sanitize.path mailbox-sanitize.timer mailbox-poll.timer mailbox-gc.timer
```
`mailbox-netns.service` recreates `mailbox-gmail` and its NAT/forward rules across reboots (`mailbox-poll.service` requires and orders after it). `mailbox-gc.timer` runs `mailbox-gc.sh gc` daily (`Persistent=true`).

## 6. Register Firstmate pull-only check shim (zero Firstmate PRs)
```bash
install -m 0700 -o agentic -g agentic /opt/mailbox/scripts/firstmate-mailbox-check.sh \
  /home/agentic/firstmate/state/mailbox.check.sh
setfacl -b /home/agentic/firstmate/state/mailbox.check.sh
FM_HOME=/home/agentic/firstmate /home/agentic/firstmate/bin/fm-check-register.sh mailbox
```
Add the standing rule in `/home/agentic/firstmate/data/captain.md`: never open `/var/lib/mailbox/released/<id>.txt` on wake; hold if `state/.afk` exists; send only the opaque `file://` link when available; read only after explicit captain approval.

## 7. Verify isolation and operations
- Probe isolation before adding real credentials: `sudo /opt/mailbox/scripts/host-integration-probe.sh`
- Retention GC (automated daily by `mailbox-gc.timer`; 30d `released`/`rejected`/`archive`, 24h `quarantine`): `sudo /opt/mailbox/scripts/mailbox-gc.sh gc`
- Emergency stop: `sudo /opt/mailbox/scripts/mailbox-gc.sh emergency-stop`
