#!/usr/bin/env bash
# Security fixes, first group (2026-12-01). Run once with sudo.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo"; exit 1; }
ADMIN_USER="${ADMIN_USER:-admin}"   # the Linux account LogDrift was set up under
HOME_DIR=/home/$ADMIN_USER
step() { printf '\n== %s ==\n' "$1"; }

step "1/4  Root-owned deploy script, and deploy the new server"
install -m 755 -o root -g root "$HOME_DIR/logdrift-deploy.sh" /usr/local/sbin/logdrift-deploy
rm -f "$HOME_DIR/logdrift-deploy.sh"
/usr/local/sbin/logdrift-deploy
if [ -f "$HOME_DIR/logdrift-start.sh" ]; then
  mv "$HOME_DIR/logdrift-start.sh" "$HOME_DIR/logdrift-start.sh.old"
  chmod 600 "$HOME_DIR/logdrift-start.sh.old"
fi

step "2/4  Take $ADMIN_USER out of the lxd group (a way to root)"
if id -nG $ADMIN_USER | grep -qw lxd; then gpasswd -d $ADMIN_USER lxd; else echo "already out"; fi

step "3/4  Turn off X11 forwarding"
echo "X11Forwarding no" > /etc/ssh/sshd_config.d/01-logdrift.conf
chmod 644 /etc/ssh/sshd_config.d/01-logdrift.conf
if sshd -t; then systemctl reload ssh; echo "applied"; else rm -f /etc/ssh/sshd_config.d/01-logdrift.conf; echo "SSH check failed, left as it was"; fi

step "4/4  Install waiting updates (a few minutes)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade

step "Checks"
echo "LogDrift: $(systemctl is-active logdrift-collector)"
echo "SSH:      $(systemctl is-active ssh)"
echo "Groups:   $(id -nG $ADMIN_USER)"
sshd -T 2>/dev/null | grep -E '^(x11forwarding|passwordauthentication|permitrootlogin) '
echo "Firewall:"; ufw status | sed 's/^/  /'
[ -f /var/run/reboot-required ] && echo "A REBOOT is needed to finish the updates (not done automatically)." || echo "No reboot needed."
