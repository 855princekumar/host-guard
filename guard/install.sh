#!/usr/bin/env bash
# host-guard installer for one Ubuntu or Debian server (Ubuntu 22.04, 24.04, 26.04; Debian 12, 13):
# a cloud instance, a VPS or bare metal. Idempotent: run it again after an update of this folder.
#
#   sudo bash install.sh --mail-to you@gmail.com[,admin2@example.com,...] --domain fleet.example.com \
#        [--mail-from you@gmail.com]   (the Gmail account that sends; default: the first --mail-to)
#        [--profile examples/profiles/NAME.conf] [--stack-dir /srv/app] [--web-logs /var/log/nginx]
#        [--login-user ubuntu] [--tz Asia/Kolkata]
#        [--report-time 09:00] [--maintenance "Sun 03:30"] [--s3-bucket NAME] [--with-trivy]
#        [--smtp-file FILE] [--admin-ip ADDRESS] [--no-base-hardening] [--lockdown web|alert]
#        [--provider NAME --monthly-price N [--currency USD]]   (the cost report, where no official price list exists)
#
# First it runs conf/base-hardening.sh (SSH by key only, fail2ban for SSH and repeat
# offenders, and with --web-logs for sign-in floods and probes, security updates);
# a host-hardening.sh in --stack-dir (EdgeShell ships one) is used instead when present.
# Then health, intrusion watch, early warning, scans, encrypted backups with restore
# tests, the patch window, kernel network hardening, outbound mining ports blocked,
# and mail for all of it. What the app on the server looks like (Docker Compose
# folder, database, backup command) is in guard.conf: start from a --profile.
#
# Every secret lives in one file, /etc/host-guard/.env (root only, mode 600):
#   SMTP_PASSWORD      the Gmail app password, asked for interactively (not echoed)
#                      or read from --smtp-file (deleted afterwards); msmtp reads it
#                      from .env, so /etc/msmtprc holds no secret
#   BACKUP_PASSPHRASE  made here once (an older /etc/host-guard/backup.key is moved in)
#   EDGESHELL_KEY, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY   optional, you fill them in
# Secrets are never printed, never written anywhere else, never mailed.
#
# Test bed only: --smtp-host H --smtp-port P --smtp-plain (an SMTP catcher, no TLS).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"

MAIL_TO="" MAIL_FROM="" DOMAIN="" ES_DIR="" PROFILE="" WEB_LOGS="" LOGIN_USER="${SUDO_USER:-ubuntu}" TZ_="Asia/Kolkata" REPORT="09:00"
PROVIDER="" MONTHLY="" CURRENCY="USD"
MAINT="Sun 03:30" S3_BUCKET="" WITH_TRIVY=0 SMTP_FILE="" BASE_HARDEN=1 ADMIN_IP="" LOCKDOWN="alert"
SMTP_HOST="smtp.gmail.com" SMTP_PORT=587 SMTP_PLAIN=0 S3_ENDPOINT="" AWS_REGION="ap-south-1"
while [ $# -gt 0 ]; do
  case "$1" in
    --mail-to) MAIL_TO="$2"; shift 2;;
    --mail-from) MAIL_FROM="$2"; shift 2;;
    --domain) DOMAIN="$2"; shift 2;;
    --stack-dir|--edgeshell-dir) ES_DIR="$2"; shift 2;;
    --profile) PROFILE="$2"; shift 2;;
    --web-logs) WEB_LOGS="$2"; shift 2;;
    --login-user) LOGIN_USER="$2"; shift 2;;
    --tz) TZ_="$2"; shift 2;;
    --report-time) REPORT="$2"; shift 2;;
    --maintenance) MAINT="$2"; shift 2;;
    --s3-bucket) S3_BUCKET="$2"; shift 2;;
    --s3-endpoint) S3_ENDPOINT="$2"; shift 2;;
    --region) AWS_REGION="$2"; shift 2;;
    --with-trivy) WITH_TRIVY=1; shift;;
    --smtp-file) SMTP_FILE="$2"; shift 2;;
    --smtp-host) SMTP_HOST="$2"; shift 2;;
    --smtp-port) SMTP_PORT="$2"; shift 2;;
    --smtp-plain) SMTP_PLAIN=1; shift;;
    --no-base-hardening) BASE_HARDEN=0; shift;;
    --admin-ip) ADMIN_IP="$2"; shift 2;;
    --lockdown) LOCKDOWN="$2"; shift 2;;
    --provider) PROVIDER="$2"; shift 2;;
    --monthly-price) MONTHLY="$2"; shift 2;;
    --currency) CURRENCY="$2"; shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done
[ -n "$MAIL_TO" ] || { echo "--mail-to is required"; exit 2; }
EMAIL_RE='^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
MAIL_TO="$(printf %s "$MAIL_TO" | tr -s ' ,' ',' | sed 's/^,//; s/,$//')"
IFS=',' read -r -a RCPTS <<< "$MAIL_TO"
for a in "${RCPTS[@]}"; do [[ "$a" =~ $EMAIL_RE ]] || { echo "--mail-to: '$a' is not an email address"; exit 2; }; done
[ -n "$MAIL_FROM" ] || MAIL_FROM="${RCPTS[0]}"
[[ "$MAIL_FROM" =~ $EMAIL_RE ]] || { echo "--mail-from is not an email address"; exit 2; }
[[ "$LOCKDOWN" =~ ^(alert|web)$ ]] || { echo "--lockdown is alert or web"; exit 2; }
[ -z "$PROFILE" ] || [ -f "$PROFILE" ] || { echo "--profile: $PROFILE not found (see examples/profiles/)"; exit 2; }
for d in "$ES_DIR" "$WEB_LOGS"; do [[ "$d" =~ ^(/[A-Za-z0-9._/-]*)?$ ]] || { echo "'$d' is not an absolute path"; exit 2; }; done
step() { printf '\n==> %s\n' "$*"; }

step "Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=600 update -qq
apt-get -o DPkg::Lock::Timeout=600 install -y -qq msmtp msmtp-mta unattended-upgrades gnupg lynis python3 curl ca-certificates \
  iptables openssl >/dev/null
if [ "$WITH_TRIVY" = 1 ] && ! command -v trivy >/dev/null; then
  # Aqua Security's signed apt repository (the official install route)
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor -o /etc/apt/keyrings/trivy.gpg
  echo "deb [signed-by=/etc/apt/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
    > /etc/apt/sources.list.d/trivy.list
  apt-get update -qq && apt-get install -y -qq trivy >/dev/null
fi

step "Secrets: one file, /etc/host-guard/.env (root only)"
install -d -m 0700 /etc/host-guard /var/lib/host-guard /var/backups/host-guard
ENVF=/etc/host-guard/.env
umask 077; [ -f "$ENVF" ] || printf '# host-guard secrets (root only). Never copy this file anywhere else.\n' > "$ENVF"; umask 022
chmod 600 "$ENVF"; chown root:root "$ENVF"
has() { grep -q "^$1=." "$ENVF"; }
setenv() {  # KEY, with the value in HG_VALUE (not on a command line, where ps could show it)
  python3 - "$ENVF" "$1" <<'PY'
import os, sys
f, k = sys.argv[1], sys.argv[2]
lines = [l for l in open(f).read().splitlines() if not l.startswith(k + '=')]
lines.append(f"{k}={os.environ['HG_VALUE']}")
open(f, 'w').write('\n'.join(lines) + '\n')
PY
}
for k in EDGESHELL_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do   # secrets once kept in guard.conf move here
  v=""; [ -f /etc/host-guard/guard.conf ] && v="$(sed -n "s/^$k=//p" /etc/host-guard/guard.conf | tail -1)"
  [ -n "$v" ] && HG_VALUE="$v" setenv "$k"
  [ -f /etc/host-guard/guard.conf ] && sed -i "/^$k=/d" /etc/host-guard/guard.conf
done
if ! has BACKUP_PASSPHRASE; then
  if [ -s /etc/host-guard/backup.key ]; then
    HG_VALUE="$(cat /etc/host-guard/backup.key)" setenv BACKUP_PASSPHRASE
    shred -u /etc/host-guard/backup.key 2>/dev/null || rm -f /etc/host-guard/backup.key
    echo "  the backup key moved into $ENVF (BACKUP_PASSPHRASE)"
  else
    HG_VALUE="$(head -c 48 /dev/urandom | base64 | tr -d '\n')" setenv BACKUP_PASSPHRASE
    echo "  NEW backup passphrase: BACKUP_PASSPHRASE in $ENVF. Copy it somewhere safe and offline now:"
    echo "  without it the encrypted backups cannot be restored."
  fi
fi
grep -q '^#\?EDGESHELL_KEY=' "$ENVF" || printf '# A read-only EdgeShell service key (API page, scope read) for fleet numbers in the daily report:\nEDGESHELL_KEY=\n' >> "$ENVF"
grep -q '^#\?AWS_ACCESS_KEY_ID=' "$ENVF" || printf '# Only when the instance has no role allowed to use the backup bucket:\nAWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\n' >> "$ENVF"
grep -q '^#\?BACKUP_REMOTE_URL=' "$ENVF" || printf '# BACKUP_REMOTE=azure: a container SAS URL; BACKUP_REMOTE=oci-par: a bucket pre-authenticated request URL:\nBACKUP_REMOTE_URL=\n' >> "$ENVF"

step "Mail (msmtp; the password stays in .env)"
umask 077
if [ "$SMTP_PLAIN" = 1 ]; then
  printf 'defaults\nauth off\ntls off\nlogfile /var/log/msmtp.log\naccount default\nhost %s\nport %s\nfrom %s\n' \
    "$SMTP_HOST" "$SMTP_PORT" "$MAIL_FROM" > /etc/msmtprc
else
  if [ -n "$SMTP_FILE" ] || ! has SMTP_PASSWORD; then
    if [ -n "$SMTP_FILE" ]; then PW="$(tr -d ' \r\n' < "$SMTP_FILE")"; shred -u "$SMTP_FILE" 2>/dev/null || rm -f "$SMTP_FILE"
    else read -r -s -p "Gmail app password for $MAIL_FROM (16 letters, not echoed): " PW; echo; PW="$(printf %s "$PW" | tr -d ' ')"; fi
    [ ${#PW} -ge 16 ] || { echo "that does not look like an app password (16 letters)"; exit 2; }
    HG_VALUE="$PW" setenv SMTP_PASSWORD; unset PW
  fi
  cat > /etc/msmtprc <<EOF
defaults
auth on
tls on
tls_trust_file /etc/ssl/certs/ca-certificates.crt
logfile /var/log/msmtp.log
account gmail
host $SMTP_HOST
port $SMTP_PORT
from $MAIL_FROM
user $MAIL_FROM
passwordeval "sed -n 's/^SMTP_PASSWORD=//p' $ENVF"
account default : gmail
EOF
fi
chmod 600 /etc/msmtprc; chown root:root /etc/msmtprc
umask 022

step "host-guard program and settings (no secrets in guard.conf)"
install -m 0755 "$HERE/hostguard.py" /usr/local/sbin/hostguard
install -d -m 0755 /usr/local/lib/host-guard
install -m 0644 "$HERE/shield.py" /usr/local/lib/host-guard/shield.py     # advisories: hostguard shield
install -m 0644 "$HERE/approvals.py" /usr/local/lib/host-guard/approvals.py   # approvals: hostguard replies / approvals
install -m 0644 "$HERE/envelope.py" /usr/local/lib/host-guard/envelope.py     # 0.7 security envelope (off until switched on)
install -m 0644 "$HERE/pricing.py" /usr/local/lib/host-guard/pricing.py       # 0.7.1 cost report off AWS
install -m 0644 "$HERE/nodes.py" /usr/local/lib/host-guard/nodes.py           # 0.8 node guard, hub side (off until switched on)
install -m 0644 "$HERE/ed25519.py" /usr/local/lib/host-guard/ed25519.py       # 0.8 signatures for node actions
if [ -d "$HERE/../node" ]; then                                                # the node app, for: hostguard nodes package DIR
  install -d -m 0755 /usr/local/lib/host-guard/node
  for f in run.py ed25519.py manifest.json; do install -m 0644 "$HERE/../node/$f" /usr/local/lib/host-guard/node/$f; done
fi
CONF=/etc/host-guard/guard.conf
if [ ! -f "$CONF" ]; then
  umask 077
  cat > "$CONF" <<EOF
# host-guard settings, no secrets (those are in /etc/host-guard/.env). Docs: host-guard/README.md
MAIL_TO=$MAIL_TO
MAIL_FROM=$MAIL_FROM
SITE=$(hostname)
DOMAIN=$DOMAIN
STACK_DIR=$ES_DIR
LOGIN_USER=$LOGIN_USER
LOCKDOWN=$LOCKDOWN
S3_BUCKET=$S3_BUCKET
S3_ENDPOINT=$S3_ENDPOINT
AWS_REGION=$AWS_REGION
# Running cost: the instance type and disk are read from the instance; set them only off EC2.
# USD_INR=88 adds rupees to the report.
EOF
  if [ -n "$PROFILE" ]; then   # the app's settings; secrets in a profile are left out (they belong in .env)
    printf '\n# From %s\n' "$(basename "$PROFILE")" >> "$CONF"
    grep -E '^[A-Z][A-Z0-9_]*=' "$PROFILE" | grep -vE '^(SMTP_PASSWORD|BACKUP_PASSPHRASE|EDGESHELL_KEY|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|MAIL_TO|MAIL_FROM|DOMAIN|STACK_DIR)=' >> "$CONF" || true
  fi
  umask 022
else   # a rerun takes the recipients given now (both values were checked above)
  for k in MAIL_TO MAIL_FROM; do
    v="${!k}"
    if grep -q "^$k=" "$CONF"; then sed -i "s|^$k=.*|$k=$v|" "$CONF"; else printf '%s=%s\n' "$k" "$v" >> "$CONF"; fi
  done
fi
chmod 600 "$CONF"

step "Where this server runs"
# The cloud is read from its own metadata service (AWS, Google Cloud, Azure, Oracle Cloud);
# anything else is a VPS or bare metal. It is written once, so later runs do not ask again;
# set CLOUD= (empty) in guard.conf to have it asked at every run instead.
CLOUD_NOW="$(/usr/local/sbin/hostguard whereami --short 2>/dev/null || echo other)"
grep -q '^CLOUD=' "$CONF" || printf 'CLOUD=%s\n' "$CLOUD_NOW" >> "$CONF"
/usr/local/sbin/hostguard whereami 2>/dev/null | sed 's/^/  /' || echo "  not detected: treated as a VPS or bare metal"
# The cost report prices the server from its provider's official price list; where none can be read
# (or its API needs a key that is not set), the provider and monthly price are asked once
if [ -n "$MONTHLY" ]; then
  /usr/local/sbin/hostguard setup --provider "${PROVIDER:-your provider}" --monthly "$MONTHLY" --currency "$CURRENCY" | sed 's/^/  /' \
    || echo "  price not saved (see above); the install goes on: sudo hostguard setup later"
elif ! /usr/local/sbin/hostguard setup --check >/dev/null 2>&1; then
  if [ -t 0 ]; then
    /usr/local/sbin/hostguard setup || true
  else
    echo "  no official price list for this provider: sudo hostguard setup --provider NAME --monthly PRICE (or --monthly-price here)"
  fi
fi

step "Kernel and network hardening (sysctl)"
install -m 0644 "$HERE/conf/sysctl-hardening.conf" /etc/sysctl.d/99-host-guard.conf
sysctl --system >/dev/null 2>&1 || true

step "Base hardening (SSH, fail2ban, security updates)"
if [ "$BASE_HARDEN" = 1 ]; then
  if [ -n "$ES_DIR" ] && [ -f "$ES_DIR/host-hardening.sh" ]; then
    echo "  using $ES_DIR/host-hardening.sh (the app's own)"
    SUDO_USER="$LOGIN_USER" bash "$ES_DIR/host-hardening.sh" ${ADMIN_IP:+--admin-ip "$ADMIN_IP"}
  else
    DOCKER_FLAG=""; [ -n "$ES_DIR" ] && DOCKER_FLAG="--docker"
    bash "$HERE/conf/base-hardening.sh" --user "$LOGIN_USER" ${ADMIN_IP:+--admin-ip "$ADMIN_IP"} \
      ${WEB_LOGS:+--web-logs "$WEB_LOGS"} $DOCKER_FLAG
  fi
fi

step "Automatic security updates (no automatic reboot: the window does it after a backup)"
install -m 0644 "$HERE/conf/52host-guard-unattended" /etc/apt/apt.conf.d/52host-guard-unattended
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades

step "Docker log rotation"
if ! command -v docker >/dev/null; then
  echo "  no Docker on this server: skipped"
elif [ ! -s /etc/docker/daemon.json ]; then
  install -d /etc/docker
  printf '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "20m", "max-file": "5"}\n}\n' > /etc/docker/daemon.json
  echo "  set (applies to containers created from now on; restart Docker in a quiet moment)"
else
  echo "  /etc/docker/daemon.json exists: left as it is"
fi

step "Unprivileged user for the security envelope (0.7; used only with PRIV_SPLIT=1)"
# Idempotent. Owns nothing but its own collect folder; cannot log in, has no home, reads no secret.
id hostguard >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin hostguard
# The user owns these and could leave a link in them: root never chowns by a path inside them
# (the parent is a real folder under root's /var/lib; "events" is made by the user itself)
[ -L /var/lib/host-guard-collect ] && rm -f /var/lib/host-guard-collect
install -d -m 0700 -o hostguard -g hostguard /var/lib/host-guard-collect
if [ -L /var/lib/host-guard-collect/events ] || { [ -e /var/lib/host-guard-collect/events ] && [ ! -d /var/lib/host-guard-collect/events ]; }; then
  rm -f /var/lib/host-guard-collect/events
fi
runuser -u hostguard -- mkdir -p -m 0700 /var/lib/host-guard-collect/events

step "Firewall additions (outbound mining ports blocked, kept across reboots)"
install -m 0755 "$HERE/conf/firewall.sh" /usr/local/sbin/host-guard-firewall
/usr/local/sbin/host-guard-firewall || true

step "Timers"
for f in "$HERE"/systemd/*.service "$HERE"/systemd/*.timer; do
  install -m 0644 "$f" /etc/systemd/system/
done
sed -i "s|@REPORT@|$REPORT|; s|@TZ@|$TZ_|" /etc/systemd/system/host-guard-report.timer
sed -i "s|@MAINT@|$MAINT|; s|@TZ@|$TZ_|" /etc/systemd/system/host-guard-patch-window.timer
systemctl daemon-reload
# host-guard-envelope does nothing while every 0.7 part is off (docs/ENVELOPE.md); host-guard-events
# is started by it, only with PRIV_SPLIT=1
for t in health watch feeds shield replies scan backup restore-test patch-window report envelope update; do
  systemctl enable --now "host-guard-$t.timer" >/dev/null
done
systemctl enable host-guard-boot.service host-guard-firewall.service >/dev/null

step "First runs"
/usr/local/sbin/hostguard watch >/dev/null || true       # baseline of files, accounts and keys
/usr/local/sbin/hostguard health >/dev/null || true      # baseline of the bans
/usr/local/sbin/hostguard test-mail || echo "  the test mail did not go out: check the app password, then: sudo hostguard test-mail"
echo
echo "host-guard installed. Status: sudo hostguard status   Report now: sudo hostguard report"
