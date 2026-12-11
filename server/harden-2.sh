#!/usr/bin/env bash
# Second group (2026-12-01). Run once with sudo.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo"; exit 1; }
ADMIN_USER="${ADMIN_USER:-admin}"   # the Linux account LogDrift was set up under
H=/home/$ADMIN_USER

install -m 755 -o root -g root "$H/logdrift-reset-user.sh" /usr/local/sbin/logdrift-reset-user
rm -f "$H/logdrift-reset-user.sh"
install -m 600 -o logdrift-collector -g logdrift-collector "$H/read.key.new" /var/lib/logdrift/read.key
rm -f "$H/read.key.new"
/usr/local/sbin/logdrift-deploy

# the live certificate key stays in /var/lib/logdrift; remove the spare copy,
# only if the live one is there and an encrypted backup exists
if [ -s /var/lib/logdrift/key.pem ] && [ -s "$H/backups/server-cert-key.enc" ]; then
  rm -f "$H/logdrift-src/spare.key" && echo "spare certificate key removed"
else
  echo "spare certificate key KEPT (no backup found)"
fi
echo "LogDrift: $(systemctl is-active logdrift-collector)"
