#!/usr/bin/env python3
"""host-guard: security, health and early warning for one Linux server (a cloud
instance, a VPS or bare metal), with or without a Docker Compose app on it.
Python 3 standard library only. Every app-specific part is a setting that is off
when empty (docs/CONFIGURATION.md); examples/profiles/ has ready combinations.

    hostguard health         every 5 min: disk, memory, containers, HTTPS, certificate,
                             data lake replication, backups, pending reboot, new fail2ban
                             bans -> alert, then "resolved"
    hostguard watch          every 5 min: intrusion signs (extra root accounts, rootkit
                             preload, miners, programs in memory-only folders, root SSH from
                             the internet, changed auth and persistence files, new SSH keys)
    hostguard feeds          every 6 h: trusted sources (CISA KEV, Ubuntu notices, OSV for the
                             Python packages inside the running containers) -> early warning
    hostguard scan           weekly: Trivy on every running image, Lynis on the host
    hostguard backup         nightly: the database (MariaDB or PostgreSQL) or BACKUP_CMD's
                             output, encrypted (gpg AES-256), kept locally and optionally
                             uploaded to S3 with a SHA-256 checksum
    hostguard restore-test   weekly: the newest backup decrypted and loaded into a throwaway
                             database (or, for BACKUP_CMD output, decrypted and unpacked)
    hostguard patch-window   in the maintenance window: reboot for security updates only
                             after a fresh backup and with replication healthy
    hostguard cost           what the server costs to run, from AWS's published prices and
                             the measured usage: per day and month, per service, per managed
                             node, and where it could be cheaper (Graviton, smaller, Lightsail)
    hostguard report         daily: one mail with everything above (and EdgeShell's fleet, if used)
    hostguard boot           after every boot: a mail, with the health check
    hostguard export         every minute (with the panel): a status file without secrets
                             for the web panel, which runs unprivileged
    hostguard shield         every 6 h: advisories (inventory against official sources);
                             hostguard findings | hold ID | fix ID | ignore ID | undo | sources | bulletins
                             (cloud and vendor bulletins: Oracle, AWS, Google Cloud, Microsoft, distributions)
    hostguard replies        every 2 min (REPLY_ACTIONS=on): act on admins' replies to
                             host-guard's mail (fix, hold, reboot; docs/APPROVALS.md)
    hostguard approvals      what waits for an admin's approval, and who approved what, how
    hostguard envelope       every minute (0.7, off until switched on): EdgeShell's security events,
                             the logs and the outbound sets into a hash-chained ledger, the
                             correlation rules, the daily seal (docs/ENVELOPE.md)
    hostguard events on|off|status | ledger verify [DAY]|status|seal | rules
    hostguard egress observe|enforce [--now]|off|status|apply | edr on|off|status | split on|off|status
    hostguard test-mail | status | unlock

Bans (SSH, repeat offenders, and with web logs sign-in floods and probes) are
fail2ban's, set up by conf/base-hardening.sh, which install.sh runs first;
host-guard reports them. Unban: sudo fail2ban-client set <jail> unbanip <address>.

Settings: /etc/host-guard/guard.conf (KEY=VALUE, no secrets). Secrets live
only in /etc/host-guard/.env (root only): SMTP_PASSWORD (the Gmail app
password; msmtp reads it from there), BACKUP_PASSPHRASE, EDGESHELL_KEY and,
without an instance role, AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY. Nothing
here prints or mails a secret.
"""
import ast
import base64
import datetime as dt
import glob
import gzip
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONF = os.environ.get('HOSTGUARD_CONF', '/etc/host-guard/guard.conf')
DEFAULTS = {
    'MAIL_TO': '', 'MAIL_FROM': '', 'SITE': socket.gethostname(), 'DOMAIN': '',
    # who is mailed by severity: MAIL_TO is L1 (every mail), L2 also gets P2 Attention and P1
    # Critical, L3 only P1 Critical; the daily report goes to MAIL_REPORT_TO (empty: L1)
    'MAIL_TO_L2': '', 'MAIL_TO_L3': '', 'MAIL_REPORT_TO': '', 'MSMTPRC': '/etc/msmtprc',
    # the app on this server: all optional, off when empty (docs/CONFIGURATION.md)
    'APP_NAME': 'the website', 'STACK_DIR': '', 'HEALTH_PATH': '/', 'WEB_SERVICE': 'nginx',
    'DB_ENGINE': 'none', 'DB_SERVICE': '', 'DB_REPLICA': '', 'BACKUP_CMD': '', 'BACKUP_PREFIX': 'backup',
    'MARIADB_IMAGE': 'mariadb:11.4', 'PG_IMAGE': 'postgres:17', 'PG_USER': 'postgres', 'BACKUP_MIN_BYTES': '1024',
    'EDGESHELL_DIR': '', 'EDGESHELL_URL': '', 'EDGESHELL_KEY': '',
    'STATE_DIR': '/var/lib/host-guard', 'NOTIFY_CMD': 'msmtp -a default',
    'EXPORT_FILE': '/var/lib/host-guard-export/status.json', 'EXPORT_GROUP': 'hgpanel',
    'DISK_WARN': '85', 'MEM_FREE_MIN': '10', 'CERT_DAYS': '14', 'LAG_WARN': '300', 'COOLDOWN_H': '6',
    'BACKUP_DIR': '/var/backups/host-guard', 'BACKUP_KEEP': '3', 'BACKUP_PASSPHRASE': '',
    'ENV_FILE': '/etc/host-guard/.env',
    'BACKUP_MAX_AGE_H': '26', 'S3_BUCKET': '', 'S3_PREFIX': 'host-guard/', 'S3_ENDPOINT': '', 'AWS_REGION': 'ap-south-1',
    # off-site copies: s3 (AWS, Google Cloud Storage with HMAC keys, OCI's S3 compatibility API, R2, B2,
    # Wasabi, MinIO), azure (a container SAS URL) or oci-par (a bucket pre-authenticated request URL);
    # empty: s3 when S3_BUCKET is set. The URL of azure and oci-par is a secret: BACKUP_REMOTE_URL in .env.
    'BACKUP_REMOTE': '',
    'MAIL_MAX_PER_HOUR': '4',       # P2 and P3 mails of one category an hour; more are held (P1 never is)
    'S3_CA_BUNDLE': '',             # a CA file for an S3 store with a private certificate (self-hosted MinIO, ...)
    'CLOUD': '',                    # aws | gcp | azure | oci | other; empty: asked from the metadata service
    'AWS_ACCESS_KEY_ID': '', 'AWS_SECRET_ACCESS_KEY': '',
    'JAILS': 'sshd recidive nginx-limit-req web-probe edgeshell-probe',
    'LOCKDOWN': 'alert',            # alert | web (stop nginx on a critical intrusion sign)
    'LOGIN_USER': 'ubuntu', 'LYNIS_MIN': '65',
    'KEV_URL': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    'USN_URL': 'https://ubuntu.com/security/notices.json?limit=30',
    'OSV_URL': 'https://api.osv.dev/v1/querybatch', 'OSV_VULN_URL': 'https://api.osv.dev/v1/vulns/',
    'CONTAINERS_PYTHON': '',
    # advisories (shield): official machine-readable sources decide; research labs, news and the
    # admins' own sources are context only and never start a fix (docs/ADVISORIES.md)
    'NVD_URL': 'https://services.nvd.nist.gov/rest/json/cves/2.0', 'EPSS_URL': 'https://api.first.org/data/v1/epss',
    'EOL_URL': 'https://endoflife.date/api/',
    'AUTO_FIX': 'off',              # off | critical: fix Critical findings by themselves, after the hold
    'AUTO_FIX_HOLD_H': '24',        # hours the admins have to hold a Critical fix before it runs
    'FIX_WINDOW': '',               # e.g. "Sun 03:30-05:00"; empty: any time after the hold
    'READER': '',                   # a reader for context web pages, e.g. https://r.jina.ai/ (pages come back
                                    # as Markdown); empty: pages are read directly. Never used for official sources.
    'SOURCES_MAX': '20',            # sources the admins may add
    'SHIELD_PATH': '/usr/local/lib/host-guard/shield.py',
    'PYCACHE': '/var/cache/host-guard',
    # approvals by reply (docs/APPROVALS.md): off | on. Replies are read from the sending
    # account's inbox over IMAP; only the mail server's own DMARC verdict for an admin address
    # counts, and a reply only names one action with the single-use code host-guard mailed
    'REPLY_ACTIONS': 'off', 'IMAP_HOST': 'imap.gmail.com', 'IMAP_PORT': '993', 'IMAP_USER': '',
    'REPLY_AUTHSERV': 'mx.google.com',   # who stamps Authentication-Results in that inbox
    'IMAP_CA': '',                       # a CA file for a mail server with its own certificate
    'REPLY_TTL_H': '24',                 # hours a code in a mail works
    'REBOOT_APPROVALS': '2', 'FIX_APPROVALS': '1',   # different admins needed (never more than there are)
    # the panel's sign-in: who may get a code (empty: every MAIL_TO address), where the panel
    # leaves its requests, and the panel's own user (only its files are read)
    'PANEL_ADMINS': '', 'PANEL_OUTBOX': '/var/lib/host-guard-panel/outbox', 'PANEL_USER': 'hgpanel',
    # 0.6.0: edge-intelligence's security loop (its docs/SECURITY-LOOP.md). Off unless INTEL_ACTIONS=1.
    'INTEL_ACTIONS': '0', 'INTEL_INBOX': '/var/lib/host-guard-intel/inbox', 'INTEL_UID': '10001',
    'INTEL_JAIL': 'recidive', 'INTEL_BANS_PER_DAY': '20',
    'INTEL_HOLD_H': '24',           # an edge-intelligence hold ends by itself after this many hours (once per finding)
    # 0.7: the security envelope (docs/ENVELOPE.md). Every part is off (or observe) until switched on.
    'EVENTS': '0', 'EVENTS_SPOOL': '/var/lib/host-guard-events/edgeshell', 'EVENTS_UID': '10001',
    'LEDGER': '0', 'LEDGER_KEEP_DAYS': '90',
    'RULES': '0', 'RULES_OFF': '', 'WORK_HOURS': '08-20', 'WORK_DAYS': 'Mon-Fri', 'RELEASE_REPOS': '',
    'EGRESS': 'off', 'EGRESS_ALLOW': '', 'EGRESS_ANY': 'udp/123', 'EGRESS_OBSERVE_DAYS': '7',
    'EDR': '0', 'AUDIT_LOG': '/var/log/audit/audit.log',
    'PRIV_SPLIT': '0', 'SPLIT_USER': 'hostguard', 'COLLECT_DIR': '/var/lib/host-guard-collect',
    'SSH_LOG': '', 'FAIL2BAN_LOG': '/var/log/fail2ban.log', 'NGINX_LOG': '', 'MQTT_LOG': '',
    # 0.8: the node guard (docs/NODE-GUARD.md). Reports read only with NODE_GUARD=1; quarantine only
    # with NODE_QUARANTINE=1, and then only by an admin on the console
    'NODE_GUARD': '0', 'NODE_INBOX': '/var/lib/host-guard-nodes/inbox', 'NODE_ACTIONS': '/var/lib/host-guard-nodes/actions',
    'NODE_QUARANTINE': '0', 'NODE_TRUST': 'first',
    # running cost: AWS's public price files (no credentials); the PRICE_* values are used
    # when they cannot be read. Mumbai list prices of 2026-11-10.
    'PRICES_URL': 'https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps',
    'INSTANCE_TYPE': '', 'PUBLIC_IPV4': 'auto', 'EBS_GB': '', 'S3_RETENTION_DAYS': '30', 'USD_INR': '',
    'PRICE_HOUR': '', 'PRICE_EBS_GB_MONTH': '0.0912', 'PRICE_EGRESS_GB': '0.1093', 'PRICE_IPV4_HOUR': '0.005',
    'PRICE_S3_GB_MONTH': '0.025',
    # 0.7.1: off AWS, the provider's own price list (guard/pricing.py), or the price an admin entered
    # with hostguard setup; PROVIDER_REGION picks a region's price where a plan list has several
    'PRICE_PROVIDER': '', 'PRICE_MONTH': '', 'PRICE_CURRENCY': 'USD', 'PRICE_SET': '', 'PROVIDER_REGION': '',
    'OVH_SUBSIDIARY': 'IE',
}
SECRETS = ('SMTP_PASSWORD', 'BACKUP_PASSPHRASE', 'EDGESHELL_KEY', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
           'BACKUP_REMOTE_URL', 'NVD_API_KEY', 'READER_KEY', 'IMAP_PASSWORD',
           'GCP_BILLING_KEY', 'DO_TOKEN', 'HETZNER_TOKEN',
           'NODE_SIGNING_KEY')   # 0.7.1: read-only price API keys (docs/COST.md); 0.8: the hub's key for node actions
REGIONS = {'ap-south-1': 'Asia Pacific (Mumbai)', 'ap-south-2': 'Asia Pacific (Hyderabad)',
           'ap-southeast-1': 'Asia Pacific (Singapore)', 'us-east-1': 'US East (N. Virginia)',
           'us-west-2': 'US West (Oregon)', 'eu-west-1': 'EU (Ireland)', 'eu-central-1': 'EU (Frankfurt)'}
KEV_WORDS = re.compile(r'\b(docker|containerd|runc|openssh|linux kernel|ubuntu|canonical|nginx|mariadb|mysql|python|'
                       r'flask|werkzeug|jinja2?|paramiko|openssl|glibc|sudo|polkit|systemd|privacyidea|mosquitto|'
                       r'tailscale|certbot|curl|git|xz)\b', re.I)
MINER = re.compile(r'(xmrig|kinsing|kdevtmpfsi|minerd|cpuminer|xmr-stak|nbminer|t-rex|lolminer|phoenixminer|kthreaddk|'
                   r'dbused)', re.I)
WATCHED = ['/etc/passwd', '/etc/shadow', '/etc/group', '/etc/sudoers', '/etc/sudoers.d/*', '/etc/ssh/sshd_config',
           '/etc/ssh/sshd_config.d/*', '/root/.ssh/authorized_keys', '/etc/crontab', '/etc/cron.d/*',
           '/var/spool/cron/crontabs/*', '/etc/systemd/system/*.service', '/etc/systemd/system/*.timer',
           '/etc/rc.local', '/etc/ld.so.preload']


# ---------------------------------------------------------------- settings and state
def read_kv(file):
    out_ = {}
    try:
        for line in open(file, encoding='utf-8'):
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                out_[k.strip()] = v.strip().strip('"').strip("'")
    except (FileNotFoundError, PermissionError):
        pass
    return out_


def conf():
    """Settings from guard.conf, secrets from .env only (a secret in guard.conf is ignored)."""
    c = dict(DEFAULTS, **{k: '' for k in SECRETS})
    plain = read_kv(CONF)
    for k, v in plain.items():
        if k in SECRETS:
            print(f'{CONF}: {k} is a secret and belongs in the .env file; ignored here', file=sys.stderr)
        else:
            c[k] = v
    for k in list(DEFAULTS) + list(SECRETS):          # the environment wins (tests, one-off runs)
        if os.environ.get('HG_' + k):
            c[k] = os.environ['HG_' + k]
    secrets = read_kv(c['ENV_FILE'])
    for k in SECRETS:
        if secrets.get(k) and not os.environ.get('HG_' + k):
            c[k] = secrets[k]
    if not c['STACK_DIR'] and c['EDGESHELL_DIR']:          # the setting's name before 0.2
        c['STACK_DIR'] = c['EDGESHELL_DIR']
    if not c['EDGESHELL_URL'] and c['DOMAIN'] and c['EDGESHELL_KEY']:
        c['EDGESHELL_URL'] = 'https://' + c['DOMAIN']
    c['SITE_URL'] = 'https://' + c['DOMAIN'] if c['DOMAIN'] else ''
    return c


C = conf()


def path(name):
    os.makedirs(C['STATE_DIR'], exist_ok=True)
    return os.path.join(C['STATE_DIR'], name)


_LOADED = {}          # file name -> its content when this run read it


def _read(name):
    try:
        with open(path(name), encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def _copy(data):
    return json.loads(json.dumps(data, default=str))


_PEEK = {}


def peek(name='state.json'):
    """A state file for reading only, parsed once per run (no copy kept for save())."""
    if name not in _PEEK:
        _PEEK[name] = _read(name)
    return _PEEK[name]


def load(name='state.json'):
    data = _read(name)
    _LOADED[name] = _copy(data)
    return data


def save(data, name='state.json'):
    """Write back only the keys this run changed, onto the file as it is now, under a lock:
    health and watch start together every 5 minutes, and a whole-file write by one
    would undo the other's result."""
    try:
        import fcntl
    except ImportError:                  # not Linux (tests elsewhere): no lock
        fcntl = None
    with open(path(name) + '.lock', 'w') as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        base, new, cur = _LOADED.get(name, {}), _copy(data), _read(name)
        for k in set(base) | set(new):
            if k not in new:
                cur.pop(k, None)
            elif base.get(k) != new[k]:
                cur[k] = new[k]
        tmp = path(name) + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(json.dumps(cur, sort_keys=True, separators=(',', ':')))   # compact: the C encoder, ~10x faster
        os.replace(tmp, path(name))
        _LOADED[name] = _copy(cur)


def sh(cmd, timeout=120, input=None):
    """Run a shell command; returns (exit code, stdout+stderr text). Never raises."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, encoding='utf-8', errors='replace',  # nosec B602
                           timeout=timeout, input=input)
        return r.returncode, (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, f'timed out after {timeout}s: {cmd[:80]}'


def out(cmd, timeout=120):
    return sh(cmd, timeout)[1]


def now():
    return time.time()


def stamp(t=None):
    return dt.datetime.fromtimestamp(t or now()).strftime('%Y-%m-%d %H:%M:%S')


# ---------------------------------------------------------------- mail
EMAIL = re.compile(r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')


LEVEL_KEYS = {'l1': 'MAIL_TO', 'l2': 'MAIL_TO_L2', 'l3': 'MAIL_TO_L3', 'report': 'MAIL_REPORT_TO'}
LEVEL_NAMES = {'l1': 'L1 (every mail)', 'l2': 'L2 (P2 Attention and P1 Critical)', 'l3': 'L3 (P1 Critical only)',
               'report': 'the daily report'}
# what each severity asks of whom: the line every mail carries
ACTION = {'critical': 'P1 Critical: act now. Mailed to L1, L2 and L3.',
          'alert': 'P2 Attention: look at it today. Mailed to L1 and L2.',
          'info': 'P3 Info: no action unless the mail asks for one. Mailed to L1.',
          'resolved': 'Resolved: nothing to do. Mailed to whoever had the problem.',
          'daily': 'Daily report: read it once a day. Mailed to the report list.'}


def recipients(level=None):
    """The addresses for a mail of this level: L1 (MAIL_TO) always, L2 from P2 Attention up, L3
    for P1 Critical; the daily report to MAIL_REPORT_TO (or L1). Each list holds one address or
    several, separated by commas or spaces; anything that is not a plain address is left out
    (and reported), so it never reaches a shell."""
    keys = {'critical': ('l1', 'l2', 'l3'), 'alert': ('l1', 'l2')}.get(level, ('l1',))
    if level == 'daily' and C['MAIL_REPORT_TO'].strip():
        keys = ('report',)
    good = []
    for k in keys:
        for a in addresses(C[LEVEL_KEYS[k]]):
            if a.lower() not in [g.lower() for g in good]:
                good.append(a)
    return good


def addresses(raw):
    good = []
    for a in re.split(r'[,\s]+', (raw or '').strip()):
        if not a:
            continue
        if not EMAIL.match(a):
            print(f'MAIL_TO: skipping {a!r}, not an email address', file=sys.stderr)
        elif a.lower() not in [g.lower() for g in good]:
            good.append(a)
    return good


LEVELS = {'critical': ('#b42318', 'Critical: act now'), 'alert': ('#b54708', 'Attention needed'),
          'resolved': ('#067647', 'Resolved'), 'info': ('#1d4ed8', 'For information')}
BADGES = {'OK': '#067647', 'PASSED': '#067647', 'YES': '#067647', 'ATTENTION': '#b54708', 'WARNING': '#b54708',
          'CRITICAL': '#b42318', 'FAILED': '#b42318', 'NO': '#b54708'}
KV = re.compile(r'^([A-Z][\w /()%.,+-]{0,38}): (\S.*)$')


def _cell(text, first=False):
    import html as h
    t = text.strip()
    color = BADGES.get(t.upper()) if not first else None
    if color:
        return (f'<span style="background:{color};color:#fff;border-radius:10px;padding:1px 9px;font-size:12px;'
                f'font-weight:600">{h.escape(t)}</span>')
    return h.escape(t)


def mail_html(subject, body, level, footer):
    """The mail as HTML, built from the plain text (which stays in the mail as the
    fallback): '== X' a heading, 'Key: value' a table row, indented lines with column
    gaps a table, other indented lines bullets. Everything is escaped: log lines can
    carry an attacker's text."""
    import html as h
    color, label = LEVELS.get(level, LEVELS['info'])
    td = 'padding:5px 10px;border-bottom:1px solid #eaecf0;vertical-align:top;font-size:14px'
    out, group, kind = [], [], None

    def flush():
        nonlocal group, kind
        if kind == 'kv':
            out.append('<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%;margin:4px 0 10px">'
                       + ''.join(f'<tr><td style="{td};color:#475467;width:36%;white-space:nowrap">{h.escape(k)}</td>'
                                 f'<td style="{td}">{_cell(v)}</td></tr>' for k, v in group) + '</table>')
        elif kind == 'table':
            n = max(len(r) for r in group)
            out.append('<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%;margin:4px 0 10px">'
                       + ''.join('<tr>' + ''.join(f'<td style="{td}{";font-weight:600" if i == 0 else ""}">'
                                                  f'{_cell(c, i == 0)}</td>' for i, c in enumerate(r + [''] * (n - len(r))))
                                 + '</tr>' for r in group) + '</table>')
        elif kind == 'ul':
            out.append('<ul style="margin:4px 0 10px;padding-left:20px">' + ''.join(
                f'<li style="margin:3px 0;font-size:14px">{h.escape(x)}</li>' for x in group) + '</ul>')
        elif kind == 'p':
            out.append(''.join(f'<p style="margin:6px 0;font-size:14px">{h.escape(x)}</p>' for x in group))
        group, kind = [], None

    def add(k, item):
        nonlocal kind
        if kind != k:
            flush()
            kind = k
        group.append(item)

    for line in body.splitlines():
        if not line.strip():
            flush()
        elif line.startswith('== '):
            flush()
            out.append(f'<h3 style="margin:18px 0 6px;padding:6px 10px;background:#f2f4f7;border-left:4px solid {color};'
                       f'font-size:15px;color:#101828">{h.escape(line[3:].strip())}</h3>')
        elif line.startswith('  '):
            cells = re.split(r'\s{2,}', line.strip())
            if len(cells) > 1:
                add('table', cells)
            else:
                add('ul', line.strip().lstrip('-* '))
        elif KV.match(line):
            add('kv', KV.match(line).groups())
        else:
            add('p', line)
    flush()
    return ('<!doctype html><html><body style="margin:0;padding:16px;background:#f9fafb;'
            'font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#101828">'
            '<div style="max-width:720px;margin:0 auto;background:#fff;border:1px solid #eaecf0;border-radius:8px;overflow:hidden">'
            f'<div style="background:{color};color:#fff;padding:14px 18px">'
            f'<div style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;opacity:.9">{h.escape(label)}'
            f' &middot; {h.escape(C["SITE"])}</div>'
            f'<div style="font-size:18px;font-weight:600;margin-top:4px">{h.escape(subject)}</div></div>'
            f'<div style="padding:8px 18px 14px">{"".join(out)}</div>'
            f'<div style="padding:10px 18px;border-top:1px solid #eaecf0;color:#667085;font-size:12px">{h.escape(footer)}'
            '</div></div></body></html>')


SEVERITY = {'critical': ('P1', 'Critical'), 'alert': ('P2', 'Attention'), 'info': ('P3', 'Info'),
            'resolved': ('', 'Resolved'), 'daily': ('', 'Daily')}
CATEGORIES = ('Intrusion', 'Correlation', 'Attack', 'Host change', 'Advisory', 'Backup', 'Health', 'Updates', 'Scan', 'Daily report',
              'Test', 'Sign-in')
# Never held by flood protection: signs of someone on the server. Holding them would let an
# intruder bury the alert that matters under a few noisy ones (red-team HOST-9).
NEVER_HELD = ('Intrusion', 'Host change', 'Daily report', 'Test', 'Sign-in', 'Approval')   # a held sign-in code is useless
KEY_CATEGORY = {'memory': 'Health', 'disk': 'Health', 'containers': 'Health', 'https': 'Health', 'cert': 'Health',
                'replication': 'Health', 'backup': 'Backup', 'backup-upload': 'Backup', 'backup-failed': 'Backup',
                'reboot': 'Updates'}


def mail_subject(subject, level, category):
    """[P1 Critical] Intrusion | web-01 | what happened. The same three parts in every mail, so an
    inbox can sort and filter by severity, then category, then server."""
    code, word = SEVERITY.get(level, SEVERITY['info'])
    return f'[{code + " " if code else ""}{word}] {category} | {C["SITE"]} | {subject}'


def _held(log, category):
    hour = now() - 3600
    return [h for h in log.get('held', []) if h['category'] == category and h['at'] > hour]


MAIL_BODY_MAX = 200_000


def mail(subject, body, key=None, level='info', category=None, to=None, route=None):
    """Send one mail. With a key, the same problem mails at most once per COOLDOWN_H
    hours; resolved() clears it. P2 and P3 mails of one category are limited to
    MAIL_MAX_PER_HOUR an hour: the rest are held, named in the next mail of that category
    and in the daily report. P1 (critical), resolved and daily mails always go out.
    Returns True when a mail went out."""
    category = category or KEY_CATEGORY.get((key or '').split(':')[0]) or 'Health'
    subject, body = (str(x).encode('utf-8', 'replace').decode('utf-8') for x in (subject, body))   # no lone surrogates
    if len(body) > MAIL_BODY_MAX:             # thousands of planted processes must not make a mail too big to deliver
        body = body[:MAIL_BODY_MAX] + f'\n\n(cut at {MAIL_BODY_MAX // 1000} KB; the rest is in {C["STATE_DIR"]})'
    alerts = load('alerts.json')
    if key and now() - alerts.get(key, {}).get('at', 0) < float(C['COOLDOWN_H']) * 3600:
        return False
    subject = re.sub(r'[\r\n]+', ' ', subject)                     # never a second header
    log = load('mail-log.json')
    if level in ('alert', 'info') and category not in NEVER_HELD:
        recent = [m for m in log.get('sent', []) if m.get('category') == category and m['at'] > now() - 3600
                  and m.get('level') in ('alert', 'info')]
        if len(recent) >= int(C['MAIL_MAX_PER_HOUR']):
            entry = {'at': now(), 'subject': subject, 'category': category, 'level': level}
            log.setdefault('held', []).append(entry)
            log['held'] = log['held'][-500:]
            log.setdefault('held_log', []).append(entry)          # kept for the daily report
            log['held_log'] = log['held_log'][-500:]
            save(log, 'mail-log.json')
            print(f'(held: {category} already mailed {len(recent)} times this hour) {subject}')
            return False
    if key:                                   # the cooldown starts with a mail that went out, not a held one
        alerts[key] = {'at': now(), 'subject': subject, 'category': category, 'level': level}
        save(alerts, 'alerts.json')
    held = _held(log, category)
    if held:
        body += (f'\n\n== Held back in the last hour ({len(held)} similar mail(s), flood protection)\n'
                 + '\n'.join(f'  {stamp(h["at"])[11:16]}  {h["subject"]}' for h in held[-20:]))
        log['held'] = [h for h in log.get('held', []) if h not in held]
    full = mail_subject(subject, level, category)
    # to: one admin only (a sign-in code); route: whose level a "resolved" mail goes to
    routed = to is None
    rcpts = recipients(route or level) if routed else [a for a in to if EMAIL.match(a)]
    to = ', '.join(rcpts)
    frm = C['MAIL_FROM'] or (rcpts[0] if rcpts else '')
    footer = f'host-guard on {C["SITE"]}{" | " + C["SITE_URL"] if C["SITE_URL"] else ""} | {stamp()}'
    if routed:                                   # what this severity asks, and of whom
        body = f'{ACTION.get(level, ACTION["info"])}\n\n{body}'
    text = '\n'.join(line[:900] for line in f'{body}\n\n-- \n{footer}\n'.splitlines()) + '\n'
    page = base64.encodebytes(mail_html(full, body, level, footer).encode()).decode()
    bnd = 'hg-' + hashlib.sha256(f'{now()}{subject}'.encode()).hexdigest()[:24]
    code, word = SEVERITY.get(level, SEVERITY['info'])
    slug = re.sub(r'[^a-z0-9]+', '-', category.lower()).strip('-')
    site = re.sub(r'[^A-Za-z0-9.-]+', '-', C['SITE']).strip('-') or 'server'
    urgent = 'X-Priority: 1\nImportance: high\n' if level == 'critical' else ''
    msg = (f'To: {to}\nFrom: host-guard {C["SITE"]} <{frm}>\nSubject: {full}\n'
           f'Date: {dt.datetime.now(dt.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")}\n'
           f'List-Id: host-guard {category} <{slug}.{site}.host-guard>\n'
           f'X-Host-Guard-Severity: {code or word}\nX-Host-Guard-Category: {category}\n{urgent}'
           f'MIME-Version: 1.0\nContent-Type: multipart/alternative; boundary="{bnd}"\n\n'
           f'--{bnd}\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n{text}\n'
           f'--{bnd}\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n{page}\n'
           f'--{bnd}--\n')
    log.setdefault('sent', []).append({'at': now(), 'subject': full, 'level': level, 'category': category})
    log['sent'] = log['sent'][-200:]
    save(log, 'mail-log.json')
    if not rcpts:
        print(f'(no MAIL_TO) {full}\n{body}')
        return False
    rc, text = sh(f'{C["NOTIFY_CMD"]} ' + ' '.join(shlex.quote(a) for a in rcpts), input=msg, timeout=60)
    if rc != 0:
        print(f'mail failed ({rc}): {text[:300]}', file=sys.stderr)
    if envelope_on():                            # 0.7: host-guard's own alerts go into the ledger too
        envelope_module().record(this(), 'hostguard', 'mail', subject=subject[:200], level=level, category=category,
                                 sent=rc == 0)
    return rc == 0


def resolved(key, subject, body=''):
    alerts = load('alerts.json')
    if key in alerts:
        old = alerts.pop(key)
        save(alerts, 'alerts.json')
        mail(subject, body or 'Back to normal.', level='resolved', category=old.get('category'), route=old.get('level'))


# One-off notices, by key prefix, and how long each stays listed (seconds). They are events,
# not conditions: nothing ever resolves them. A ban notice (keyed before 0.5.1) leaves at
# once; a host change leaves after a day, which still keeps the same change from mailing twice.
EVENT_KEYS = {'ban-': 0, 'host-': 24 * 3600}


def expire_events(t=None):
    """Take the one-off notices out of the open problems, silently (no "resolved" mail).
    Returns how many left."""
    t = now() if t is None else t
    alerts = load('alerts.json')
    keep = {k: v for k, v in alerts.items()
            if not any(k.startswith(p) and t - v.get('at', 0) >= age for p, age in EVENT_KEYS.items())}
    if len(keep) != len(alerts):
        save(keep, 'alerts.json')
    return len(alerts) - len(keep)


def upload_problem(kind, st, body, key):
    """What a failed upload means, in words: whether the store refused it (and why) or the
    request never reached it. AWS's own message is kept; it names the identity and the action."""
    text = body.decode('utf-8', 'replace') if isinstance(body, bytes) else str(body)
    code = (re.search(r'<Code>(.*?)</Code>', text) or [None, ''])[1]
    said = (re.search(r'<Message>(.*?)</Message>', text, re.S) or [None, text[:300]])[1].strip()
    if st == 0:
        return (f'The request never reached the off-site store ({kind}): {said}\n'
                'Nothing was refused. Check this server\'s internet access, DNS and the endpoint.')
    if code in ('InvalidAccessKeyId', 'SignatureDoesNotMatch'):
        why = 'the key ID or the secret key is wrong (check AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the .env file)'
    elif code in ('AuthorizationHeaderMalformed', 'PermanentRedirect', 'IllegalLocationConstraintException'):
        why = 'the bucket is in another region (set AWS_REGION in guard.conf to the bucket\'s region)'
    elif code == 'NoSuchBucket':
        why = 'no bucket of that name (check S3_BUCKET)'
    elif st == 403:
        why = (f'the key works, but its permissions do not allow writing {key}. If the policy allows '
               f'only some folders, set S3_PREFIX to one of them (now {C["S3_PREFIX"]!r})')
    else:
        why = 'see the store\'s answer below'
    return f'The off-site store ({kind}) refused the upload: {st} {code}'.rstrip() + f'.\nLikely: {why}.\nThe store said: {said}'


# ---------------------------------------------------------------- the Docker Compose app (optional)
def compose(args, timeout=120):
    if not C['STACK_DIR']:
        return 1, 'no STACK_DIR set'
    return sh(f'docker compose --project-directory {shlex.quote(C["STACK_DIR"])} {args}', timeout)


def containers():
    """[{name, service, state, health, status}] of the Compose app (none without STACK_DIR)."""
    rc, text = compose('ps -a --format json')
    rows = []
    if rc != 0:
        return rows
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        rows.append({'name': d.get('Name'), 'service': d.get('Service'), 'state': d.get('State'),
                     'health': d.get('Health') or '', 'status': d.get('Status'), 'image': d.get('Image')})
    return rows


ONE_SHOT = {'init-data', 'lake-init', 'mfa-db-init'}


def api(path_):
    """GET from EdgeShell's API with the read-only key (daily report). None when not set up."""
    if not (C['EDGESHELL_KEY'] and C['EDGESHELL_URL']):
        return None
    ctx = ssl.create_default_context()
    if os.environ.get('HG_INSECURE_TLS'):           # the test bed's self-signed certificate
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(C['EDGESHELL_URL'].rstrip('/') + '/api/v1' + path_,
                                 headers={'Authorization': 'Bearer ' + C['EDGESHELL_KEY'], 'User-Agent': 'host-guard'})
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx) as r:  # nosec B310
            return json.load(r)
    except Exception as e:
        return {'error': str(e)[:120]}


def replication():
    """The database replica's state: (ok, text); (None, why) when there is none to check.
    DB_REPLICA is the replica's Compose service (MariaDB or MySQL)."""
    if not C['DB_REPLICA']:
        return None, 'not configured'
    rc, text = compose(f"exec -T {shlex.quote(C['DB_REPLICA'])} sh -c 'mariadb -uroot -p\"$MARIADB_ROOT_PASSWORD\" "
                       f"-e \"SHOW REPLICA STATUS\\G\"'", timeout=30)
    if rc != 0:
        return None, 'replica not reachable: ' + text.splitlines()[-1][:120] if text else 'replica not reachable'
    f = dict(re.findall(r'^[ \t]*(\w+):[ \t]*(.*)$', text, re.M))     # an empty value stays empty
    if not f:
        return None, 'no replication configured'
    io_ok, sql_ok = f.get('Slave_IO_Running', f.get('Replica_IO_Running')), f.get('Slave_SQL_Running', f.get('Replica_SQL_Running'))
    lag = f.get('Seconds_Behind_Master', f.get('Seconds_Behind_Source'))
    ok = io_ok == 'Yes' and sql_ok == 'Yes' and (lag or '').isdigit() and int(lag) <= int(C['LAG_WARN'])
    detail = f'IO {io_ok}, SQL {sql_ok}, {lag} s behind'
    if f.get('Last_Error'):
        detail += ', last error: ' + f['Last_Error'][:160]
    return ok, detail


# ---------------------------------------------------------------- health (every 5 min)
def mem_free_pct():
    m = {}
    for line in open('/proc/meminfo'):
        k, v = line.split(':', 1)
        m[k] = int(v.split()[0])
    return int(m.get('MemAvailable', 0) * 100 / max(1, m.get('MemTotal', 1)))


def disk_pct(p='/'):
    s = shutil.disk_usage(p)
    return int(s.used * 100 / s.total)


def cert_days():
    if not C['DOMAIN']:
        return None
    rc, text = sh(f'echo | timeout 15 openssl s_client -connect 127.0.0.1:443 -servername {C["DOMAIN"]} 2>/dev/null '
                  f'| openssl x509 -noout -enddate', 30)
    m = re.search(r'notAfter=(.*)', text)
    if not m:
        return None
    try:
        end = dt.datetime.strptime(m.group(1).strip().replace('  ', ' '), '%b %d %H:%M:%S %Y %Z')
    except ValueError:
        return None
    return (end - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days


def https_code():
    target = C['DOMAIN'] or 'localhost'
    rc, text = sh(f'curl -sk -o /dev/null -w "%{{http_code}}" --max-time 20 --resolve {target}:443:127.0.0.1 '
                  + shlex.quote(f'https://{target}{C["HEALTH_PATH"]}'), 30)
    return text.strip()[-3:] if rc == 0 else '000'


def checks():
    """Each check: (key, problem or None, subject, details). A check that crashes is reported
    as its own problem; the other checks and their mails still run."""
    try:
        return _checks()
    except Exception as e:
        return [('health-check', True, 'A health check failed to run', f'{type(e).__name__}: {str(e)[:300]}')]


def _checks():
    """Each check: (key, problem or None, subject, details)."""
    res = []
    free = mem_free_pct()
    res.append(('memory', free < int(C['MEM_FREE_MIN']), f'Low memory: {free}% free',
                out('free -h') + '\n\nTop memory users:\n' + out('ps -eo pid,comm,%mem,rss --sort=-rss | head -8')))
    d = disk_pct()
    res.append(('disk', d >= int(C['DISK_WARN']), f'Disk {d}% full',
                out('df -h /') + '\n\nDocker:\n' + out('docker system df') +
                '\n\nFree space: sudo docker image prune -af (old images); check data/ and backups.'))
    if C['STACK_DIR']:
        rows = containers()
        bad = [r for r in rows if r['service'] not in ONE_SHOT and (r['state'] != 'running' or r['health'] == 'unhealthy')]
        if rows:
            res.append(('containers', bool(bad), 'Container down: ' + ', '.join(r['service'] for r in bad),
                        '\n'.join(f'{r["service"]:<14} {r["status"]}' for r in rows)))
        else:
            res.append(('containers', True, f'{C["APP_NAME"]}: no container running', compose('ps -a')[1][:2000]))
    if C['DOMAIN']:
        code = https_code()
        res.append(('https', not code.startswith(('2', '3')), f'{C["APP_NAME"]} not answering (HTTP {code})',
                    f'https://{C["DOMAIN"]}{C["HEALTH_PATH"]} answered {code} from the server itself.'))
    days = cert_days()
    if days is not None:
        res.append(('cert', days < int(C['CERT_DAYS']), f'TLS certificate expires in {days} days',
                    'certbot renews it about 30 days before expiry; check its logs (docker compose logs certbot, '
                    'or journalctl -u certbot).'))
    ok, detail = replication()
    if ok is not None:
        res.append(('replication', not ok, 'Database replication: ' + detail,
                    'The replica is behind or stopped: check it before relying on it.'))
    if backup_configured():
        last = load().get('backup', {}).get('at', 0)
        age = (now() - last) / 3600 if last else None
        res.append(('backup', age is None or age > float(C['BACKUP_MAX_AGE_H']),
                    'No recent backup' + (f' ({age:.0f} h old)' if age else ''),
                    'Run: sudo hostguard backup, and check: journalctl -u host-guard-backup'))
    if os.path.exists('/var/run/reboot-required'):
        pk = open('/var/run/reboot-required.pkgs').read().split() if os.path.exists('/var/run/reboot-required.pkgs') else []
        res.append(('reboot', True, 'Reboot needed after security updates',
                    'Packages: ' + ' '.join(pk[:20]) + '\nIt happens in the maintenance window after a backup.'
                    + _reboot_offer()))
    else:
        res.append(('reboot', False, '', ''))
    return res


def health():
    problems = 0
    for key, bad, subject, body in checks():
        if bad:
            problems += 1
            mail(subject, body, key=key, level='alert', category=KEY_CATEGORY.get(key, 'Health'))
        else:
            resolved(key, {'memory': 'Memory back to normal', 'disk': 'Disk back under the limit',
                           'containers': 'Every container running again', 'https': f'{C["APP_NAME"]} answering again',
                           'cert': 'TLS certificate renewed', 'replication': 'Database replication healthy again',
                           'backup': 'Backups fresh again', 'reboot': 'Rebooted, no restart pending'}.get(key, key + ' ok'))
    fresh = new_bans()
    expire_events()
    try:
        intel_inbox()                            # 0.6.0: edge-intelligence's actions (off unless INTEL_ACTIONS=1)
    except Exception as e:                       # it must never stop the health check
        print(f'intel-inbox: {type(e).__name__}: {e}')
    try:
        sample_usage()
    except Exception as e:                       # cost figures must never stop the health check
        print(f'usage sample failed: {e}', file=sys.stderr)
    s = load()
    s['health'] = {'at': now(), 'problems': problems}
    save(s)
    print(f'health: {problems} problem(s), {sum(len(v) for v in fresh.values())} new ban(s)')
    return problems


# ---------------------------------------------------------------- fail2ban (the bans are fail2ban's)
def fail2ban(totals=True):
    """{jail: {'now': n, 'total': n, 'ips': [...]}} for the jails that exist. Without totals, one
    `fail2ban-client banned` (fail2ban 0.11+) gives every jail's addresses, 'total' None: each
    fail2ban-client is a Python process of its own (about 0.4 s of CPU), so the 5-minute check
    starts one, not one per jail. Older fail2ban, or totals asked: the status of each jail."""
    want = C['JAILS'].split()
    if not totals:
        rc, text = sh('fail2ban-client banned', 15)
        if rc == 0:
            try:
                got = {}
                for d in ast.literal_eval(text.strip()):           # a Python literal; never evaluated as code
                    for j, ips in d.items():
                        if j in want:
                            got[str(j)] = {'now': len(ips), 'total': None, 'ips': [str(i) for i in ips]}
                return got
            except (ValueError, SyntaxError, AttributeError, TypeError, MemoryError, RecursionError):
                pass
    jails = {}
    for jail in want:
        rc, text = sh(f'fail2ban-client status {jail}', 15)
        if rc != 0:
            continue
        def num(label, text=text):
            m = re.search(label + r':\s*(\d+)', text)
            return int(m.group(1)) if m else 0
        m = re.search(r'Banned IP list:\s*(.*)', text)
        jails[jail] = {'now': num('Currently banned'), 'total': num('Total banned'),
                       'ips': m.group(1).split() if m else []}
    return jails


WHY = {'sshd': 'guessing SSH logins', 'recidive': 'banned again and again (every port, 1 week)',
       'nginx-limit-req': 'flooding the sign-in pages', 'edgeshell-probe': 'probing for .env, .git or admin pages',
       'web-probe': 'probing for .env, .git or admin pages'}


def new_bans(jails=None):
    """Addresses banned since the last check, by jail; mailed once per set."""
    s = load()
    hourly = now() - float(s.get('jail_counts_at') or 0) > 3600       # totals (one process per jail) once an hour
    jails = fail2ban(totals=hourly) if jails is None else jails
    if 'banned' not in s:                       # the first check is the baseline: nothing mailed
        s['banned'] = {j: v['ips'] for j, v in jails.items()}
        save(s)
        return {}
    before = {j: set(v) for j, v in s.get('banned', {}).items()}
    fresh = {j: sorted(set(v['ips']) - before.get(j, set())) for j, v in jails.items()}
    fresh = {j: ips for j, ips in fresh.items() if ips}
    s['banned'] = {j: v['ips'] for j, v in jails.items()}
    old = s.get('jail_counts', {})
    s['jail_counts'] = {j: {'now': v['now'], 'total': v['total'] if v['total'] is not None else
                            max((old.get(j, {}).get('total') or 0) + len(fresh.get(j, [])), v['now'])}
                         for j, v in jails.items()}   # for the dashboard
    if all(v['total'] is not None for v in jails.values()):
        s['jail_counts_at'] = now()
    hist = s.setdefault('ban_log', [])
    hist.extend({'at': now(), 'jail': j, 'ip': ip} for j, ips in fresh.items() for ip in ips)
    s['ban_log'] = hist[-500:]
    save(s)
    if fresh:
        lines = [f'{ip}: {WHY.get(j, j)} ({j})' for j, ips in fresh.items() for ip in ips]
        # a ban is an event, not a condition: nothing ever "resolves" it, so it carries no key and
        # never sits among the open problems (only new addresses reach this point: no repeats)
        mail(f'Blocked {len(lines)} address(es)', category='Attack', body='\n'.join(lines[:50]) +
             '\n\nUnban one: sudo fail2ban-client set <jail> unbanip <address>', level='alert')
    return fresh


# ---------------------------------------------------------------- watch (every 5 min)
def sha(p):
    try:
        with open(p, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def snapshot():
    return {f: sha(f) for f in sorted({f for pat in WATCHED for f in glob.glob(pat)})}


def web(action):
    """Stop or start the web server: a Compose service with STACK_DIR, else a systemd unit."""
    svc = shlex.quote(C['WEB_SERVICE'])
    return compose(f'{action} {svc}') if C['STACK_DIR'] else sh(f'systemctl {action} {svc}', 60)


def lockdown(reason):
    s = load()
    if C['LOCKDOWN'] == 'web':
        web('stop')
        s['lockdown'] = {'at': now(), 'reason': reason}
        save(s)
        return (f'{C["WEB_SERVICE"]} stopped: {C["APP_NAME"]} is unreachable from the internet until you run: '
                'sudo hostguard unlock')
    return 'LOCKDOWN is "alert": nothing stopped. Investigate now.'


PASSWD, PROC = '/etc/passwd', '/proc'
CGNAT = ipaddress.ip_network('100.64.0.0/10')          # Tailscale and carrier NAT: not the internet


def root_logins_from_internet(journal):
    """Addresses of root SSH logins from public addresses, from sshd's "Accepted ... for root
    from ADDRESS" lines only. Anything else in the text (a loader warning while
    /etc/ld.so.preload points at a missing library mentions "from /etc/ld.so.preload") is
    not a login. The journal is read with -o cat, so sshd's own line starts with "Accepted":
    a user name an attacker chose ("Invalid user Accepted x for root from ...") never does."""
    found = []
    for m in re.finditer(r'^Accepted (?:password|publickey|keyboard-interactive/pam|'
                         r'gssapi-with-mic|hostbased) for root from (\S+) port \d+ ssh2', journal, re.M):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not (ip.is_private or ip.is_loopback or ip.is_link_local or ip in CGNAT):
            found.append(str(ip))
    return found


def end_sessions(name):
    """End the SSH logins of one account, found by sshd's process title ("sshd: NAME@pts/0",
    "sshd-session: NAME [priv]"). Never by user ID: a second UID 0 account shares root's ID,
    and killing by it would kill every root process on the server (sshd, Docker, the web
    server, this program). Returns the process IDs ended."""
    title = re.compile(r'^sshd(-session)?: ' + re.escape(name) + r'(@|\s|$)')
    ended = []
    for pid in filter(str.isdigit, os.listdir(PROC)):
        try:
            with open(os.path.join(PROC, pid, 'cmdline'), 'rb') as f:
                cmd = f.read().replace(b'\0', b' ').decode(errors='replace').strip()
        except OSError:
            continue
        if title.match(cmd):
            sh(f'kill -9 {pid}')
            ended.append(int(pid))
    return ended


SNAP_UNIT = re.compile(r'^/etc/systemd/system/snap\.([a-z0-9][a-z0-9-]*)\.')
NEVER_EXPLAINED = ('/etc/passwd', '/etc/shadow', '/etc/group', '/etc/sudoers', '/root/.ssh/', '/etc/ld.so.preload',
                   '/etc/crontab', '/etc/cron.d/', '/var/spool/cron/', '/etc/ssh/')


def recent_snap_changes(window=1800):
    """Names of the snaps that snapd finished installing or refreshing in the last WINDOW seconds,
    from snapd itself (snap changes --abs-time)."""
    rc, text = sh('snap changes --abs-time 2>/dev/null', 20)
    names = set()
    if rc != 0:
        return names
    for row in text.splitlines()[1:]:
        cols = row.split(None, 4)
        if len(cols) < 5 or cols[1] != 'Done' or not re.search(r'(?i)\b(refresh|install)', cols[4]):
            continue
        try:
            ready = dt.datetime.fromisoformat(cols[3].replace('Z', '+00:00')).timestamp()
        except ValueError:
            continue
        if now() - ready <= window:
            names.update(re.findall(r'"([a-z0-9][a-z0-9-]*)"', cols[4]))
    return names


def dpkg_explains(p):
    """'as shipped by package X' when a Debian package owns P and P is byte for byte what that
    package installed (dpkg --verify lists no difference for it), else None."""
    if not os.path.isfile(p):
        return None
    rc, text = sh(f'dpkg-query -S {shlex.quote(p)} 2>/dev/null', 15)
    owner = next((r for r in text.splitlines() if r.endswith(': ' + p) and not r.startswith('diversion')), None)
    if rc != 0 or not owner:
        return None
    for pkg in (x.strip().split(':')[0] for x in owner.rsplit(': ', 1)[0].split(',')):
        rc, out = sh(f'dpkg --verify {shlex.quote(pkg)} 2>&1', 60)
        if rc not in (0, 1) or 'error' in out.lower():
            continue
        if not any(r.split()[-1] == p for r in out.splitlines() if r.strip()):
            return f'as shipped by package {pkg}'
    return None


def update_explains(changed):
    """{file: why} for the changed files an update explains: a snap unit rewritten while snapd
    refreshed that snap, or a file identical to what its package installed. Accounts, sudo,
    SSH, cron and the preload file are never explained: they always alert."""
    why, snaps = {}, None
    for p in changed:
        if p.startswith(NEVER_EXPLAINED):
            continue
        m = SNAP_UNIT.match(p)
        if m:
            snaps = recent_snap_changes() if snaps is None else snaps
            if m.group(1) in snaps:
                why[p] = f'snapd refreshed {m.group(1)}'
            continue
        reason = dpkg_explains(p)
        if reason:
            why[p] = reason
    return why


WATCH_LABELS = (('New account that can log in: ', 'New login account'), ('SSH key(s) added', 'SSH key added'),
                ('A program runs from a temporary folder', 'Program running from a temporary folder'),
                ('Security-relevant files changed', 'Security files changed'))


def watch_subject(alerts):
    """What the watch found, in the subject: 'New login account: support; SSH key added'."""
    parts = []
    for a in alerts:
        for start, label in WATCH_LABELS:
            if a.startswith(start):
                m = re.match(r'New account that can log in: "([^"]+)"', a)
                parts.append(f'{label}: {m.group(1)}' if m else label)
                break
        else:
            parts.append(a.splitlines()[0][:60])
    return '; '.join(dict.fromkeys(parts))[:150] or 'Host security alert'


def watch():
    s = load()
    critical, alerts = [], []
    if s.get('lockdown') and C['LOCKDOWN'] == 'web':
        compose('stop nginx')                                 # keep it stopped across restarts
    with open(PASSWD, encoding='utf-8', errors='replace') as f:
        passwd = [line.split(':') for line in f.read().splitlines() if line.count(':') >= 6]
    for p in passwd:
        if p[2] == '0' and p[0] != 'root':
            sh(f'usermod -L -e 1 {shlex.quote(p[0])}')
            ended = end_sessions(p[0])
            critical.append(f'Extra root (UID 0) account "{p[0]}": locked; '
                            + (f'{len(ended)} of its SSH login process(es) ended' if ended else 'no open login of it'))
    logins = sorted(p[0] for p in passwd if not p[6].endswith(('nologin', 'false', 'sync')) and p[0] != 'root')
    known = s.setdefault('logins', logins)
    for u in sorted(set(logins) - set(known)):
        alerts.append(f'New account that can log in: "{u}". If it is not yours: sudo usermod -L {u}')
    s['logins'] = logins
    if os.path.exists('/etc/ld.so.preload') and open('/etc/ld.so.preload').read().strip():
        critical.append('/etc/ld.so.preload is set (a classic rootkit technique):\n' + open('/etc/ld.so.preload').read()[:300])
    qdir = path('quarantine')
    os.makedirs(qdir, exist_ok=True)
    for pid in filter(str.isdigit, os.listdir(PROC)):
        try:
            exe = os.readlink(f'{PROC}/{pid}/exe')
            comm = open(f'{PROC}/{pid}/comm').read().strip()
            cmd = open(f'{PROC}/{pid}/cmdline', 'rb').read().replace(b'\0', b' ').decode(errors='replace')[:200]
        except OSError:
            continue
        if MINER.search(comm) or MINER.search(os.path.basename(exe)) or exe.startswith(('/dev/shm/', '/run/shm/')):  # nosec B108
            q = os.path.join(qdir, f'{pid}-{os.path.basename(exe).replace(" (deleted)", "")}')
            q = quarantine_copy(f'{PROC}/{pid}/exe', q)
            sh(f'kill -9 {pid}')
            critical.append(f'Suspicious process killed: pid {pid} {comm} ({exe})\n  command: {cmd}\n  copy kept: {q}')
        elif re.match(r'^/(tmp|var/tmp)/', exe):
            alerts.append(f'A program runs from a temporary folder: {exe} ({comm}, pid {pid})')
    edr_critical = []                            # 0.7: mailed as critical, never a reason for a lockdown
    if _on(C['EDR']):                            # 0.7: behaviour checks (docs/EDR.md)
        try:
            envelope_module().edr_watch(this(), s, edr_critical, alerts)
        except Exception as e:
            alerts.append(f'the behaviour checks failed: {e}')
    keyfile = f'/home/{C["LOGIN_USER"]}/.ssh/authorized_keys'
    keys = open(keyfile).read() if os.path.exists(keyfile) else ''
    if 'keys' in s and keys != s['keys']:
        added = [k[:100] for k in keys.splitlines() if k.strip() and k not in s['keys'].splitlines()]
        if added:
            alerts.append(f'SSH key(s) added for {C["LOGIN_USER"]} (not removed: if they are not yours, delete them '
                          f'from {keyfile} now):\n' + '\n'.join(added))
    s['keys'] = keys
    rc, journal = sh("journalctl -u ssh -u sshd --since -6min -o cat 2>/dev/null | grep 'Accepted .* for root from'")
    for ip in root_logins_from_internet(journal):
        critical.append(f'Root logged in over SSH from the internet: {ip}')
    snap = snapshot()
    if 'files' in s:
        changed = [f for f in snap if s['files'].get(f) != snap[f]] + [f for f in s['files'] if f not in snap]
        why = update_explains(changed) if changed else {}
        if why:                                   # kept for the report, no alert: an update did it
            log_ = s.setdefault('explained', [])
            log_.extend({'at': now(), 'file': f, 'why': w} for f, w in why.items())
            s['explained'] = log_[-200:]
        changed = [f for f in changed if f not in why]
        if changed:
            alerts.append('Security-relevant files changed (normal after updates or your own edits; check if '
                          'not):\n' + '\n'.join('  ' + f for f in changed)
                          + ''.join(f'\n  (also changed, by an update: {f}, {w})' for f, w in why.items()))
    s['files'] = snap
    s['watch'] = {'at': now(), 'critical': len(critical) + len(edr_critical), 'alerts': len(alerts)}
    findings = s.setdefault('findings', [])
    findings.extend({'at': now(), 'text': t.splitlines()[0]} for t in critical + edr_critical + alerts)
    s['findings'] = findings[-100:]
    try:
        save(s)
    except OSError as e:                              # a full disk must not silence an intrusion alert
        alerts.append(f'host-guard could not save its state: {e}')
    if critical or edr_critical:
        action = lockdown('; '.join(c.splitlines()[0] for c in critical)) if critical else \
            'No lockdown: any local process can name itself like a kernel thread, so this alone never stops the site.'
        mail('Intrusion signs on the server', '\n\n'.join(critical + edr_critical + alerts) + '\n\n' + action,
             level='critical', category='Intrusion')
    elif alerts:
        key = 'host-' + hashlib.sha1(''.join(alerts).encode(), usedforsecurity=False).hexdigest()[:10]
        mail(watch_subject(alerts), '\n\n'.join(alerts), key=key, level='alert', category='Host change')
    print(f'watch: {len(critical) + len(edr_critical)} critical, {len(alerts)} alert(s)')


QUARANTINE_MAX = 64 * 1024 * 1024


def quarantine_copy(src, dst, limit=QUARANTINE_MAX):
    """Keep at most limit bytes of a suspicious program (a huge or sparse file must not fill
    the disk). Returns where it was kept, or why not."""
    try:
        with open(src, 'rb') as a, open(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0),
                                                0o600), 'wb') as b:
            left = limit
            while left > 0:
                chunk = a.read(min(1 << 20, left))
                if not chunk:
                    break
                b.write(chunk)
                left -= len(chunk)
            cut = left == 0 and a.read(1)
        os.chmod(dst, 0)
        return dst + (f' (first {limit // (1024 * 1024)} MiB only)' if cut else '')
    except OSError as e:
        try:
            os.remove(dst)
        except OSError:
            pass
        return f'not kept: {e.strerror or e}'


def unlock():
    s = load()
    s.pop('lockdown', None)
    save(s)
    web('start')
    print(C['WEB_SERVICE'], 'started')


# ---------------------------------------------------------------- feeds (every 6 h)
def public_connection(address, *args, **kw):
    """socket.create_connection that keeps the socket only when its peer is a public address:
    checked on the connection actually made, before a byte is sent (no TLS hello either), so a
    name that resolves elsewhere between a check and the read does not help."""
    sock = socket.create_connection(address, *args, **kw)
    ip = ipaddress.ip_address(sock.getpeername()[0].split('%')[0])
    if not ip.is_global or ip.is_multicast:
        sock.close()
        raise urllib.error.URLError(f'{address[0]} is at {ip}, not a public address: refused')
    return sock


class _PublicHTTPS(urllib.request.HTTPSHandler):
    """Opens https connections only to public addresses (public_connection)."""

    def https_open(self, req):
        import http.client

        class Conn(http.client.HTTPSConnection):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self._create_connection = public_connection
        return self.do_open(Conn, req, context=ssl.create_default_context())


SECRET_HEADERS = ('authorization', 'x-goog-api-key', 'cookie', 'apikey', 'x-api-key')


class _PublicRedirect(urllib.request.HTTPRedirectHandler):
    """https only; with `hosts`, never off those hosts; a key or cookie header never follows a
    redirect to another host (urllib would copy every header to it)."""
    def __init__(self, hosts=None):
        super().__init__()
        self.hosts = tuple(hosts or ())

    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        if not newurl.startswith('https://'):
            raise urllib.error.URLError(f'redirect to {newurl[:80]} refused (https only)')
        new_host = (urllib.parse.urlsplit(newurl).hostname or '').lower()
        if self.hosts and new_host not in self.hosts:
            raise urllib.error.URLError(f'redirect to {new_host[:60]} refused (only {", ".join(self.hosts)})')
        new = super().redirect_request(req, fp, code, msg, hdrs, newurl)
        if new is not None and new_host != (urllib.parse.urlsplit(req.full_url).hostname or '').lower():
            for h in list(new.headers):
                if h.lower() in SECRET_HEADERS:
                    del new.headers[h]
        return new


def fetch(url, data=None, timeout=60, headers=None, accept='application/json', limit=None, public_only=False,
          hosts=None, keep_root=False):
    """The body of an https (or test http) URL, at most `limit` bytes, gunzipped. public_only:
    https to public addresses only, through every redirect (for addresses the admins chose).
    hosts: redirects may not leave them. keep_root: never in the unprivileged child (a key)."""
    limit = limit or FEED_MAX
    if not url.startswith(('https://',) if public_only else ('https://', 'http://')):
        raise ValueError(f'not an allowed web address: {url[:80]}')
    if hosts and (urllib.parse.urlsplit(url).hostname or '').lower() not in hosts:
        raise ValueError(f'not an allowed host: {url[:80]}')
    if _on(C['PRIV_SPLIT']) and not keep_root:  # 0.7: the download runs as the unprivileged user
        env_ = envelope_module()
        ids = env_.split_user_ids(this())
        if ids:
            return env_.fetch_unprivileged(this(), ids, url, data, timeout, headers, accept, limit, public_only, hosts)
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={'User-Agent': 'host-guard', 'Accept': accept, 'Accept-Encoding': 'gzip',
                                          **({'Content-Type': 'application/json'} if data is not None else {}),
                                          **(headers or {})})
    open_ = (urllib.request.build_opener(_PublicHTTPS(), _PublicRedirect(hosts)).open if public_only
             else urllib.request.urlopen)
    with open_(req, timeout=timeout) as r:  # nosec B310 (scheme checked above)
        body = r.read(limit + 1)
    if body[:2] == b'\x1f\x8b':                 # AWS's price files come gzip-compressed, asked for or not
        body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(limit + 1)
    if len(body) > limit:
        raise ValueError(f'answer larger than {limit // (1024 * 1024)} MiB')
    return body


def get_json(url, data=None, timeout=60, headers=None):
    return json.loads(fetch(url, data, timeout, headers).decode('utf-8', 'replace'))


def get_text(url, timeout=60, headers=None, public_only=False):
    return fetch(url, None, timeout, headers, accept='text/html, application/rss+xml, application/xml, text/*',
                 limit=TEXT_MAX, public_only=public_only).decode('utf-8', 'replace')


def read_page(url, public_only=False):
    """A context web page as text. Through READER (e.g. https://r.jina.ai/, which returns the
    page as Markdown) when set, else directly with the HTML tags taken out. Only ever for
    context: what a reader returns could be changed on the way, so it never decides a fix."""
    if C['READER']:
        try:
            return get_text(C['READER'].rstrip('/') + '/' + url, timeout=90, public_only=public_only,
                            headers={'Authorization': f'Bearer {C["READER_KEY"]}'} if C['READER_KEY'] else None)
        except Exception as e:                      # the reader down or over its limit: read it directly
            print(f'reader failed for {url[:80]} ({str(e)[:80]}); reading it directly')
    html_ = get_text(url, public_only=public_only)[:1024 * 1024]
    html_ = _drop_blocks(html_)
    html_ = re.sub(r'(?i)<br\s*/?>|</(p|div|li|h[1-6]|tr|article|section)>', '\n', html_)
    return html.unescape(re.sub(r'<[^<>]*>', ' ', html_))


BLOCK_OPEN = re.compile(r'<(script|style|noscript)\b')


def _drop_blocks(h):
    """h without its script, style and noscript blocks, in linear time (an unclosed one ends
    the page)."""
    low, out, pos = h.lower(), [], 0
    while True:
        m = BLOCK_OPEN.search(low, pos)
        if not m:
            out.append(h[pos:])
            break
        out.append(h[pos:m.start()])
        e = low.find('</' + m.group(1), m.end())
        if e < 0:
            break
        g = low.find('>', e)
        pos = g + 1 if g >= 0 else len(h)
    return ' '.join(out)


TEXT_MAX = 20 * 1024 * 1024


FEED_MAX = 200 * 1024 * 1024           # the CISA list is about 1.5 MB, AWS's biggest price file about 30 MB


def installed_packages():
    rc, text = sh("dpkg-query -W -f='${Package} ${Version}\\n'", 60)
    return dict(line.split(' ', 1) for line in text.splitlines() if ' ' in line) if rc == 0 else {}


def python_packages(service):
    rc, text = compose(f'exec -T {service} sh -c "pip list --format=freeze 2>/dev/null || pip freeze"', 60)
    pkgs = {}
    for line in text.splitlines():
        if '==' in line:
            n, v = line.split('==', 1)
            pkgs[n.strip().lower()] = v.strip()
    return pkgs


def feeds():
    s = load()
    seen = set(s.get('seen', []))
    first = 'seen' not in s
    news, urgent = [], []
    try:
        kev = get_json(C['KEV_URL'])
        for v in kev.get('vulnerabilities', []):
            kid = 'kev:' + v['cveID']
            if kid in seen:
                continue
            seen.add(kid)
            text = f"{v.get('vendorProject', '')} {v.get('product', '')}".lower()
            if not first and KEV_WORDS.search(text):
                urgent.append(f"ACTIVELY EXPLOITED (CISA KEV) {v['cveID']}: {v.get('vendorProject')} {v.get('product')}\n"
                              f"  {v.get('shortDescription', '')[:300]}\n  Required action: {v.get('requiredAction', '')[:200]}")
    except Exception as e:
        news.append(f'(CISA KEV not reachable: {str(e)[:80]})')
    try:
        pk = installed_packages()
        usn = get_json(C['USN_URL'])
        for n in usn.get('notices', []):
            nid = 'usn:' + n.get('id', '')
            if nid in seen:
                continue
            seen.add(nid)
            names = {p.get('name') for r in (n.get('release_packages') or {}).values() for p in r} if isinstance(
                n.get('release_packages'), dict) else set()
            hit = sorted(names & set(pk))
            if hit and not first:
                news.append(f"Ubuntu {n['id']}: {n.get('title', '')[:120]} (installed here: {', '.join(hit[:8])})\n"
                            '  Applied by unattended-upgrades within a day; a reboot follows in the window if needed.')
    except Exception as e:
        news.append(f'(Ubuntu notices not reachable: {str(e)[:80]})')
    for svc in C['CONTAINERS_PYTHON'].split():
        try:
            pkgs = python_packages(svc)
        except Exception as e:
            news.append(f'(Python packages of {svc} not readable: {str(e)[:80]})')
            continue
        if not pkgs:
            continue
        try:
            res = get_json(C['OSV_URL'], {'queries': [{'package': {'name': n, 'ecosystem': 'PyPI'}, 'version': v}
                                                      for n, v in sorted(pkgs.items())]})
        except Exception as e:
            news.append(f'(OSV not reachable for {svc}: {str(e)[:80]})')
            continue
        for (n, v), r in zip(sorted(pkgs.items()), res.get('results', []), strict=False):
            for vul in r.get('vulns', []) or []:
                vid = f"osv:{svc}:{n}:{vul['id']}"
                if vid in seen:
                    continue
                seen.add(vid)
                try:
                    det = get_json(C['OSV_VULN_URL'] + urllib.parse.quote(vul['id']))
                except Exception:
                    det = {}
                fixed = sorted({e.get('fixed') for a in det.get('affected', []) for rg in a.get('ranges', [])
                                for e in rg.get('events', []) if e.get('fixed')})
                line = (f"{svc}: {n} {v} has {vul['id']}{' (' + ', '.join(det.get('aliases', [])[:2]) + ')' if det.get('aliases') else ''}"
                        f"\n  {det.get('summary', '')[:200]}\n  fixed in: {', '.join(fixed) or 'no fix released yet'}"
                        f"\n  Ship it through a release (Dependabot, CI); the server never patches the app by itself.")
                (news if first else urgent).append(line)
    s['feeds'] = {'at': now(), 'urgent': len(urgent), 'news': len([n for n in news if not n.startswith('(')])}
    hist = s.setdefault('feed_items', [])
    hist.extend({'at': now(), 'text': t.splitlines()[0]} for t in urgent + news if not t.startswith('('))
    s['feed_items'] = hist[-200:]
    sent = True
    if first:
        mail(category='Advisory', subject='Early warning switched on',
             body=f'Baseline recorded: {len(seen)} known advisories. From now on only new '
             'ones that touch this server are mailed.\n\n' + '\n\n'.join(news[:30]))
    elif urgent:
        sent = mail(f'{len(urgent)} security warning(s) for this server', '\n\n'.join(urgent + news), level='critical',
                    category='Advisory')
    elif [n for n in news if not n.startswith('(')]:
        mail(f'{len(news)} new security notice(s)', '\n\n'.join(news), category='Advisory')
    if sent:                                  # an urgent warning that did not go out is tried again next run
        s['seen'] = sorted(seen)
    save(s)
    down = [n for n in news if n.startswith('(')]
    print(f'feeds: {len(urgent)} urgent, {len(news) - len(down)} notices, {len(seen)} known'
          + (f'; {len(down)} source(s) not reachable: ' + ' '.join(down) if down else ''))


# ---------------------------------------------------------------- scan (weekly)
def scan():
    report, worst = [], []
    images = sorted({r['image'] for r in containers() if r.get('image')})
    if shutil.which('trivy'):
        for img in images:
            rc, text = sh(f'trivy image --quiet --scanners vuln --severity HIGH,CRITICAL --format json {img}', 900)
            try:
                data = json.loads(text[text.index('{'):])
            except ValueError:
                report.append(f'{img}: scan failed')
                continue
            vulns = [v for r in data.get('Results', []) for v in (r.get('Vulnerabilities') or [])]
            crit = [v for v in vulns if v.get('Severity') == 'CRITICAL']
            fixable = [v for v in crit if v.get('FixedVersion')]
            report.append(f'{img}: {len(crit)} critical, {len(vulns) - len(crit)} high ({len(fixable)} critical with a fix)')
            worst += [f"{img}: {v['VulnerabilityID']} {v.get('PkgName')} {v.get('InstalledVersion')} -> {v.get('FixedVersion')}"
                      for v in fixable[:10]]
    else:
        report.append('Trivy is not installed (sudo bash install.sh --with-trivy)')
    score = None
    if shutil.which('lynis'):
        sh('lynis audit system --quiet --no-colors --report-file ' + path('lynis-report.dat'), 1200)
        m = re.search(r'hardening_index=(\d+)', open(path('lynis-report.dat')).read()) if os.path.exists(
            path('lynis-report.dat')) else None
        score = int(m.group(1)) if m else None
        report.append(f'Lynis hardening index: {score}')
    s = load()
    s['scan'] = {'at': now(), 'lines': report, 'fixable_critical': worst, 'lynis': score}
    save(s)
    low = score is not None and score < int(C['LYNIS_MIN'])
    mail(category='Scan', subject='Weekly security scan' + (' (action needed)' if worst or low else ''), body=
         '\n'.join(report) + ('\n\nCritical with a fix available:\n' + '\n'.join(worst) if worst else '') +
         (f'\n\nLynis below {C["LYNIS_MIN"]}: see {path("lynis-report.dat")}' if low else ''),
         level='alert' if worst or low else 'info')
    print('\n'.join(report))


# ---------------------------------------------------------------- S3 (SigV4, stdlib)
def aws_creds():
    if C['AWS_ACCESS_KEY_ID'] and C['AWS_SECRET_ACCESS_KEY']:
        return C['AWS_ACCESS_KEY_ID'], C['AWS_SECRET_ACCESS_KEY'], None
    try:                                                     # the instance role, through IMDSv2
        tok = urllib.request.urlopen(urllib.request.Request(  # nosec B310
            'http://169.254.169.254/latest/api/token', method='PUT',
            headers={'X-aws-ec2-metadata-token-ttl-seconds': '300'}), timeout=3).read().decode()
        h = {'X-aws-ec2-metadata-token': tok}
        base = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'
        role = urllib.request.urlopen(urllib.request.Request(base, headers=h), timeout=3).read().decode().split()[0]  # nosec B310
        c = json.load(urllib.request.urlopen(urllib.request.Request(base + role, headers=h), timeout=3))  # nosec B310
        return c['AccessKeyId'], c['SecretAccessKey'], c['Token']
    except Exception:
        raise RuntimeError('no AWS credentials: give the instance a role, or set AWS_ACCESS_KEY_ID and '
                           'AWS_SECRET_ACCESS_KEY in /etc/host-guard/.env') from None


def s3(method, key, body=b'', extra=None):
    """One S3 request (path style, SigV4). Returns (status, headers, body)."""
    region = C['AWS_REGION']
    endpoint = (C['S3_ENDPOINT'] or f'https://s3.{region}.amazonaws.com').rstrip('/')
    host = urllib.parse.urlparse(endpoint).netloc
    access, secret, token = aws_creds()
    t = dt.datetime.now(dt.timezone.utc)
    amz, day = t.strftime('%Y%m%dT%H%M%SZ'), t.strftime('%Y%m%d')
    payload = hashlib.sha256(body).hexdigest()
    uri = '/' + urllib.parse.quote(C['S3_BUCKET']) + ('/' + urllib.parse.quote(key) if key else '')
    query = ''
    if '?' in uri:
        uri, query = uri.split('?', 1)
    headers = {'host': host, 'x-amz-content-sha256': payload, 'x-amz-date': amz, **(extra or {})}
    if token:
        headers['x-amz-security-token'] = token
    signed = ';'.join(sorted(headers))
    canon = '\n'.join([method, uri, query, ''.join(f'{k}:{headers[k]}\n' for k in sorted(headers)), signed, payload])
    scope = f'{day}/{region}/s3/aws4_request'
    sts = '\n'.join(['AWS4-HMAC-SHA256', amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ('AWS4' + secret).encode()
    for part in (day, region, 's3', 'aws4_request'):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    headers['Authorization'] = f'AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={sig}'
    req = urllib.request.Request(endpoint + uri + ('?' + query if query else ''), data=body if method in ('PUT', 'POST') else None,
                                 method=method, headers={k2: v for k2, v in headers.items() if k2 != 'host'})
    ctx = ssl.create_default_context(cafile=C['S3_CA_BUNDLE']) if C['S3_CA_BUNDLE'] else None
    try:
        with urllib.request.urlopen(req, timeout=300, context=ctx) as r:  # nosec B310
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except (urllib.error.URLError, OSError) as e:          # unreachable, TLS refused: a failure, not a crash
        return 0, {}, str(e).encode()


REMOTES = ('s3', 'azure', 'oci-par')


def remote_kind():
    """Where the off-site copy goes: s3, azure, oci-par, or '' (none)."""
    kind = (C['BACKUP_REMOTE'] or ('s3' if C['S3_BUCKET'] else '')).lower()
    if kind and kind not in REMOTES:
        raise RuntimeError(f'BACKUP_REMOTE={kind} is not one of: {", ".join(REMOTES)}')
    return kind


def remote(method, name, body=b'', digest=''):
    """One request for the off-site copy NAME: PUT, GET or HEAD. Returns (status, headers, body).
    s3 signs with SigV4; azure (SAS) and oci-par (pre-authenticated request) carry their
    permission in the URL, so the URL is a secret."""
    kind, key = remote_kind(), C['S3_PREFIX'] + name
    if kind == 's3':
        extra = {'x-amz-checksum-sha256': base64.b64encode(bytes.fromhex(digest)).decode(),
                 'x-amz-server-side-encryption': 'AES256', 'content-type': 'application/octet-stream'} if digest else None
        return s3(method, key, body, extra)
    url = C['BACKUP_REMOTE_URL']
    if not url:
        return 0, {}, f'BACKUP_REMOTE={kind} needs BACKUP_REMOTE_URL in {C["ENV_FILE"]}'.encode()
    base, _, query = url.partition('?')
    target = base.rstrip('/') + '/' + urllib.parse.quote(key) + ('?' + query if query else '')
    if urllib.parse.urlparse(target).scheme not in ('https', 'http'):
        return 0, {}, b'BACKUP_REMOTE_URL is not an http(s) URL'
    headers = {'Content-Type': 'application/octet-stream'} if method == 'PUT' else {}
    if kind == 'azure' and method == 'PUT':
        headers.update({'x-ms-blob-type': 'BlockBlob', 'x-ms-version': '2021-08-06'})
    req = urllib.request.Request(target, data=body if method == 'PUT' else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:  # nosec B310 (http or https only, checked above)
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except (urllib.error.URLError, OSError) as e:
        return 0, {}, str(e).encode()


def remote_confirms(headers, data):
    """Does a HEAD answer prove the store holds exactly data? Every size and MD5 the store
    reports must match, and at least one must be there (stores report different ones:
    Content-Length, x-goog-stored-content-length, Content-MD5, x-goog-hash md5=...)."""
    h = {k.lower(): v for k, v in headers.items()}
    md5 = base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest()).decode()
    seen = []
    for k in ('content-length', 'x-goog-stored-content-length'):
        if h.get(k, '').isdigit():
            seen.append(int(h[k]) == len(data))
    if h.get('content-md5'):
        seen.append(h['content-md5'] == md5)
    for part in h.get('x-goog-hash', '').split(','):
        if part.strip().startswith('md5='):
            seen.append(part.strip()[4:] == md5)
    return bool(seen) and all(seen)


# ---------------------------------------------------------------- backup (nightly) and restore test (weekly)
DUMP = ("exec -T {svc} sh -c 'mariadb-dump -uroot -p\"$MARIADB_ROOT_PASSWORD\" --all-databases --single-transaction "
        "--routines --events --triggers --hex-blob'")
MARIADB_DUMP_LOCAL = 'mariadb-dump --all-databases --single-transaction --routines --events --triggers --hex-blob'
PG_DUMP = "exec -T {svc} pg_dumpall -U {user}"
PG_DUMP_LOCAL = 'sudo -u postgres pg_dumpall'
PG_LIST_DBS = 'SELECT datname FROM pg_database WHERE NOT datistemplate'
PG_COUNT_TABLES = ("SELECT count(*) FROM information_schema.tables "
                   "WHERE table_schema NOT IN ('pg_catalog', 'information_schema')")


def backup_configured():
    return bool(C['BACKUP_CMD'] or C['DB_ENGINE'] in ('mariadb', 'postgres'))


def dump_command():
    """The shell command that writes the backup to stdout, and the file's inner extension."""
    if C['BACKUP_CMD']:
        return C['BACKUP_CMD'], 'gz'
    if C['DB_ENGINE'] == 'mariadb':
        if C['STACK_DIR'] and C['DB_SERVICE']:
            return f'docker compose --project-directory {shlex.quote(C["STACK_DIR"])} ' + DUMP.format(
                svc=shlex.quote(C['DB_SERVICE'])), 'sql.gz'
        return MARIADB_DUMP_LOCAL, 'sql.gz'
    if C['DB_ENGINE'] == 'postgres':
        if C['STACK_DIR'] and C['DB_SERVICE']:
            return f'docker compose --project-directory {shlex.quote(C["STACK_DIR"])} ' + PG_DUMP.format(
                svc=shlex.quote(C['DB_SERVICE']), user=shlex.quote(C['PG_USER'])), 'sql.gz'
        return PG_DUMP_LOCAL, 'sql.gz'
    return None, None


def backup():
    os.makedirs(C['BACKUP_DIR'], mode=0o700, exist_ok=True)
    if not C['BACKUP_PASSPHRASE']:
        raise SystemExit(f'no BACKUP_PASSPHRASE in {C["ENV_FILE"]} (install.sh creates it; keep a copy offline)')
    cmd, ext = dump_command()
    if not cmd:
        print('nothing to back up: set DB_ENGINE or BACKUP_CMD (docs/CONFIGURATION.md)')
        return
    t = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    name = f'{C["BACKUP_PREFIX"]}-{t}.{ext}.gpg'
    target = os.path.join(C['BACKUP_DIR'], name)
    raw = target[:-4]
    rc, text = sh('bash -o pipefail -c ' + shlex.quote(f'{cmd} | gzip -9 > {shlex.quote(raw)}'), 1800)
    size = os.path.getsize(raw) if os.path.exists(raw) else 0
    if rc != 0 or size < int(C['BACKUP_MIN_BYTES']):
        mail('Backup FAILED', f'The backup did not complete (exit {rc}, {size} bytes):\n{text[-800:]}',
             key='backup-failed', level='alert')
        raise SystemExit(1)
    rc, text = sh(f'gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 '
                  f'--symmetric --cipher-algo AES256 -o {target} {raw}', 600, input=C['BACKUP_PASSPHRASE'] + '\n')
    os.remove(raw)
    if rc != 0:
        mail('Backup FAILED', 'Encryption failed:\n' + text[-500:], key='backup-failed', level='alert')
        raise SystemExit(1)
    os.chmod(target, 0o600)
    digest = hashlib.sha256(open(target, 'rb').read()).hexdigest()
    uploaded, kind = None, remote_kind()
    if kind:
        data = open(target, 'rb').read()
        st, hdr, body = remote('PUT', name, data, digest)
        if st not in (200, 201):
            mail('Backup upload FAILED', upload_problem(kind, st, body[:2000], C['S3_PREFIX'] + name),
                 key='backup-upload', level='alert')
            raise SystemExit(1)
        st2, hdr2, _ = remote('HEAD', name)
        uploaded = st2 == 200 and remote_confirms(hdr2, data)
        if not uploaded:
            mail('Backup upload not confirmed', f'The off-site store ({kind}) answered {st2} to HEAD',
                 key='backup-upload', level='alert')
            raise SystemExit(1)
        resolved('backup-upload', 'Backup uploads working again')
    for old in sorted(glob.glob(os.path.join(C['BACKUP_DIR'], f'{C["BACKUP_PREFIX"]}-*.gpg')))[:-int(C['BACKUP_KEEP'])]:
        os.remove(old)
    s = load()
    s['backup'] = {'at': now(), 'name': name, 'bytes': os.path.getsize(target), 'sha256': digest, 's3': uploaded,
                   'remote': kind if uploaded else ''}
    save(s)
    resolved('backup-failed', 'Backups working again')
    print(f'backup: {name}, {os.path.getsize(target)} bytes, off-site={kind if uploaded else "no"}')


MARIADB_AS_ROOT = 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot'    # the password stays off every command line


def db_env(name, value):
    """A root-only env file for the throwaway database (a password on a command line is readable in /proc)."""
    f = path('restore-test.env')
    with open(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600), 'w') as fh:
        fh.write(f'{name}={value}\n')
    return shlex.quote(f)


def restore_test():
    """The newest backup, from S3 when configured (else local), decrypted and loaded into
    a throwaway MariaDB or PostgreSQL container (table counts reported). Output of
    BACKUP_CMD, or a server without Docker: decrypted and unpacked completely."""
    s = load()
    name = s.get('backup', {}).get('name')
    if not name:
        raise SystemExit('no backup yet')
    work = path('restore-test')
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o700)
    enc = os.path.join(work, name)
    if remote_kind():
        st, hdr, body = remote('GET', name)
        if st != 200:
            mail(category='Backup', subject='Restore test FAILED',
                 body=f'Could not download {name} from the off-site store ({remote_kind()}): {st}',
                 level='alert')
            raise SystemExit(1)
        open(enc, 'wb').write(body)
    else:
        shutil.copy(os.path.join(C['BACKUP_DIR'], name), enc)
    ok_sum = hashlib.sha256(open(enc, 'rb').read()).hexdigest() == s['backup']['sha256']
    rc, text = sh('bash -o pipefail -c ' + shlex.quote(f'gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 '
                                                       f'-d {enc} | gunzip > {work}/dump.sql'),
                  900, input=C['BACKUP_PASSPHRASE'] + '\n') if ok_sum else (1, 'checksum differs: not opened')
    lines = []
    docker = shutil.which('docker') is not None
    how = 'decrypted and unpacked'
    if rc == 0 and ok_sum and (C['BACKUP_CMD'] or C['DB_ENGINE'] not in ('mariadb', 'postgres') or not docker):
        size = os.path.getsize(f'{work}/dump.sql')
        lines = [f'{size // 1024} KB after unpacking'] if size > 0 else []
    elif rc == 0 and ok_sum and C['DB_ENGINE'] == 'postgres':
        how = 'into a throwaway PostgreSQL'
        pw = base64.b16encode(os.urandom(12)).decode()
        cname = 'host-guard-restore-test'
        sh(f'docker rm -f {cname}', 30)
        sh(f'docker run -d --name {cname} --network none --env-file {db_env("POSTGRES_PASSWORD", pw)} '
           f'-v {work}:/restore:ro {C["PG_IMAGE"]}', 300)
        for _ in range(60):
            if sh(f'docker exec {cname} pg_isready -U postgres', 20)[0] == 0:
                break
            time.sleep(2)
        rc, text = sh(f'docker exec {cname} psql -q -U postgres -v ON_ERROR_STOP=0 -f /restore/dump.sql', 1800)
        if rc == 0:
            psql = f'docker exec {cname} psql -U postgres -At'
            dbs = sh(psql + ' -c ' + shlex.quote(PG_LIST_DBS), 60)[1]
            for db in dbs.split():                     # names only go to -d, quoted; the SQL is fixed
                n = sh(f'{psql} -d {shlex.quote(db)} -c ' + shlex.quote(PG_COUNT_TABLES), 60)[1]
                lines.append(f'{db}: {n.strip()} tables')
        sh(f'docker rm -f {cname}', 60)
    elif rc == 0 and ok_sum:
        how = 'into a throwaway MariaDB'
        pw = base64.b16encode(os.urandom(12)).decode()
        cname = 'host-guard-restore-test'
        sh(f'docker rm -f {cname}', 30)
        sh(f'docker run -d --name {cname} --network none --env-file {db_env("MARIADB_ROOT_PASSWORD", pw)} '
           f'-v {work}:/restore:ro {C["MARIADB_IMAGE"]}', 300)
        for _ in range(60):
            if sh(f'docker exec {cname} healthcheck.sh --connect', 20)[0] == 0:
                break
            time.sleep(2)
        rc, text = sh(f'docker exec {cname} sh -c ' + shlex.quote(MARIADB_AS_ROOT + ' < /restore/dump.sql'), 1800)
        if rc == 0:
            q = ("SELECT concat(table_schema, '.', table_name), table_rows FROM information_schema.tables WHERE "
                 "table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') "
                 "ORDER BY table_rows DESC LIMIT 12")
            rc2, rows = sh(f'docker exec {cname} sh -c ' + shlex.quote(MARIADB_AS_ROOT + ' -N -e ' + shlex.quote(q)), 120)
            lines = rows.splitlines()
        sh(f'docker rm -f {cname}', 60)
    shutil.rmtree(work, ignore_errors=True)
    good = rc == 0 and ok_sum and len(lines) > 0
    s = load()
    s['restore_test'] = {'at': now(), 'ok': good, 'backup': name, 'tables': lines[:12]}
    save(s)
    mail(category='Backup', subject='Restore test ' + ('passed' if good else 'FAILED'), body=
         f'Backup {name}: checksum {"matches" if ok_sum else "DOES NOT MATCH"}, restored '
         f'{how if good else "with errors: " + text[-400:]}.\n\nWhat it holds:\n' +
         '\n'.join(lines), level='info' if good else 'alert')
    print('restore-test:', 'ok' if good else 'FAILED')
    if not good:
        raise SystemExit(1)


# ---------------------------------------------------------------- patch window
def patch_window():
    if not os.path.exists('/var/run/reboot-required'):
        print('no reboot needed')
        return
    ok, detail = replication()
    if ok is False:
        mail(category='Updates', subject='Reboot postponed',
             body='Security updates need a reboot, but data lake replication is not healthy '
             f'({detail}). It is tried again in the next window.', key='reboot-postponed', level='alert')
        return
    backup()
    pkgs = open('/var/run/reboot-required.pkgs').read().split() if os.path.exists('/var/run/reboot-required.pkgs') else []
    s = load()
    s['planned_reboot'] = {'at': now(), 'packages': pkgs}
    save(s)
    mail(category='Updates', subject='Rebooting for security updates',
         body='Packages: ' + ' '.join(pkgs[:30]) + '\nA fresh backup was taken first. '
         'You get a mail when the server is back, with its health.')
    sh('systemctl reboot', 30)


def _reboot_offer():
    """The reply line for "reboot now", when replies are on (never stops the health check)."""
    if C['REPLY_ACTIONS'] != 'on':
        return ''
    try:
        return approvals_module().offer_text(this(), [('reboot', 'now', 'reboot now for the security updates')])
    except Exception as e:
        print(f'health: no reboot reply code ({e})')
        return ''


def approved_reboot(by):
    """A reboot that admins approved (by mail, on the dashboard): a backup first, as in the
    maintenance window, and not while data lake replication is broken. Returns (ok, what)."""
    ok, detail = replication()
    if ok is False:
        return False, f'not rebooted: data lake replication is not healthy ({detail})'
    backup()
    s = load()
    s['planned_reboot'] = {'at': now(), 'packages': [], 'by': by}
    save(s)
    mail(category='Updates', level='alert', subject='Rebooting now: approved by admins',
         body=f'Approved by {by}. A fresh backup was taken first. You get a mail when the server is back, with its health.')
    rc, out_ = sh('systemctl reboot', 30)
    return rc == 0, 'rebooting' if rc == 0 else f'systemctl reboot failed: {out_[:200]}'


def boot():
    time.sleep(int(os.environ.get('HG_BOOT_WAIT', '90')))
    s = load()
    planned = s.pop('planned_reboot', None)
    save(s)
    problems = [f'{subj}' for key, bad, subj, _ in checks() if bad and key != 'reboot']
    mail(category='Updates' if planned else 'Health',
         subject='Server started' + (' after the planned patch reboot' if planned else ' (not planned by host-guard)'), body=
         out('uptime') + '\n\nHealth: ' + ('all good' if not problems else '\n  ' + '\n  '.join(problems)),
         level='info' if planned and not problems else 'alert')



# ---------------------------------------------------------------- running cost (daily report, `hostguard cost`)
def cpu_times():
    f = [int(x) for x in open('/proc/stat').readline().split()[1:]]
    return sum(f), f[3] + (f[4] if len(f) > 4 else 0)        # total, idle + iowait


def net_bytes():
    rx = tx = 0
    for line in open('/proc/net/dev').readlines()[2:]:
        name, data = line.split(':', 1)
        name = name.strip()
        if name == 'lo' or name.startswith(('docker', 'br-', 'veth')):
            continue                                       # only what leaves the machine
        v = data.split()
        rx, tx = rx + int(v[0]), tx + int(v[8])
    return rx, tx


def size_mb(text):
    m = re.match(r'([\d.]+)\s*([KMGT]?i?B)', text.strip())
    if not m:
        return 0.0
    mult = {'B': 1 / 1048576, 'KB': 1 / 1024, 'KiB': 1 / 1024, 'MB': 1, 'MiB': 1, 'GB': 1024, 'GiB': 1024,
            'TB': 1048576, 'TiB': 1048576}.get(m.group(2), 1)
    return float(m.group(1)) * mult


def container_usage():
    """{service: (cpu %, memory MB)} for the stack's running containers."""
    names = {r['name']: r['service'] for r in containers()}
    rc, text = sh("docker stats --no-stream --format '{{json .}}'", 60)
    use = {}
    for line in text.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        svc = names.get(d.get('Name'))
        if svc:
            use[svc] = (float(d.get('CPUPerc', '0%').rstrip('%') or 0), size_mb(d.get('MemUsage', '0B').split('/')[0]))
    return use


def sample_usage():
    """One usage sample (every health run, 5 min); about 9 days are kept."""
    u = load('usage.json')
    total, idle = cpu_times()
    last = u.get('cpu_last')
    cpu = round(100.0 * (1 - (idle - last[1]) / max(1, total - last[0])), 1) if last else None
    m = {}
    for line in open('/proc/meminfo'):
        k, v = line.split(':', 1)
        m[k] = int(v.split()[0])
    mem = round(100.0 * (1 - m.get('MemAvailable', 0) / max(1, m.get('MemTotal', 1))), 1)
    rx, tx = net_bytes()
    st = shutil.disk_usage('/')
    sample = {'t': now(), 'cpu': cpu, 'mem': mem, 'rx': rx, 'tx': tx, 'disk_gb': round(st.used / 1e9, 2),
              'svc': {k: [round(c, 2), round(mb, 1)] for k, (c, mb) in container_usage().items()}}
    u['cpu_last'] = [total, idle]
    u['mem_total_mb'] = round(m.get('MemTotal', 0) / 1024)
    u['samples'] = (u.get('samples', []) + [sample])[-2600:]
    save(u, 'usage.json')
    return sample


def imds(path_):
    """Instance metadata through IMDSv2; None off EC2."""
    try:
        tok = urllib.request.urlopen(urllib.request.Request(  # nosec B310
            'http://169.254.169.254/latest/api/token', method='PUT',
            headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'}), timeout=2).read().decode()
        return urllib.request.urlopen(urllib.request.Request(  # nosec B310
            'http://169.254.169.254/latest/meta-data/' + path_, headers={'X-aws-ec2-metadata-token': tok}),
            timeout=2).read().decode().strip()
    except Exception:
        return None


MD = 'http://169.254.169.254'
CLOUD_NAMES = {'aws': 'AWS', 'gcp': 'Google Cloud', 'azure': 'Azure', 'oci': 'Oracle Cloud',
               'other': 'not a known cloud (a VPS or bare metal)'}
# VPS providers without the big clouds' metadata service: told apart by the machine's firmware
# strings (DMI) or the reverse name of its own public address. CLOUD=<name> skips the guessing.
PROVIDERS = {
    'digitalocean': ('DigitalOcean', r'digitalocean', r'\.digitalocean\.com$'),
    'hetzner': ('Hetzner', r'hetzner', r'\.your-server\.de$|\.hetzner\.(?:com|de|cloud)$'),
    'linode': ('Linode (Akamai)', r'linode|akamai', r'\.linodeusercontent\.com$|\.members\.linode\.com$'),
    'vultr': ('Vultr', r'vultr', r'\.vultrusercontent\.com$'),
    'scaleway': ('Scaleway', r'scaleway', r'\.scw\.cloud$'),
    'upcloud': ('UpCloud', r'upcloud', r'\.upcloud\.host$'),
    'ovh': ('OVHcloud', r'\bovh', r'\.ovh\.net$|\.vps\.ovh\.\w+$'),
    'contabo': ('Contabo', r'contabo', r'\.contaboserver\.net$'),
    'hostinger': ('Hostinger', r'hostinger', r'\.hstgr\.(?:cloud|io|net)$'),
    'ionos': ('IONOS', r'\bionos\b', r'\.(?:ionos|1and1)\.\w+$|\.online-server\.cloud$'),
}
CLOUD_NAMES.update({k: v[0] for k, v in PROVIDERS.items()})
DMI = '/sys/class/dmi/id'
_CLOUD = {}


def _dmi(name):
    try:
        with open(os.path.join(DMI, name), encoding='utf-8', errors='replace') as f:
            return f.read().strip()[:80]
    except OSError:
        return ''


def _public_names(wait=3.0):
    """Reverse names of this server's own public addresses (a VPS usually has one on its
    interface). Each lookup runs in a thread, so a slow resolver costs at most `wait` seconds."""
    rc, text = sh('hostname -I', 5)
    addrs = []
    for a in text.split() if rc == 0 else []:
        try:
            if ipaddress.ip_address(a).is_global:
                addrs.append(a)
        except ValueError:
            continue
    names = [socket.gethostname()]
    import threading

    def look(a):
        try:
            names.append(socket.gethostbyaddr(a)[0])
        except OSError:
            pass
    threads = [threading.Thread(target=look, args=(a,), daemon=True) for a in addrs[:4]]
    for t in threads:
        t.start()
    for t in threads:
        t.join(wait)
    return [n.lower() for n in names if n]


def provider_guess(names=None):
    """The VPS provider, from the firmware strings, then the reverse names; '' when unknown."""
    firmware = ' '.join(_dmi(n) for n in ('sys_vendor', 'product_name', 'bios_vendor', 'chassis_vendor', 'board_vendor'))
    for key, (_, fw, _) in PROVIDERS.items():
        if re.search(fw, firmware, re.I):
            return key
    for n in _public_names() if names is None else names:
        for key, (_, _, rdns) in PROVIDERS.items():
            if re.search(rdns, n, re.I):
                return key
    return ''


def _md(url, headers, timeout=1.0):
    r = urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout)  # nosec B310 (fixed URLs)
    return r.read().decode().strip(), r.headers


def cloud_info():
    """The cloud this server runs on and its machine type and region, from the cloud's own
    metadata service (each answers only with its own header, so a wrong guess fails fast).
    Off those, a VPS provider (Contabo, Hostinger, Hetzner, DigitalOcean, ...) from the firmware
    strings or the reverse name of its public address. CLOUD=aws|gcp|azure|oci|contabo|...|other
    skips the guessing. Asked once per run."""
    if _CLOUD:
        return _CLOUD

    def aws():
        t = imds('instance-type')
        return {'type': t, 'region': imds('placement/region') or ''} if t else None

    def gcp():
        h = {'Metadata-Flavor': 'Google'}
        text, hdr = _md(MD + '/computeMetadata/v1/instance/machine-type', h)
        if hdr.get('Metadata-Flavor') != 'Google':
            return None
        return {'type': text.rsplit('/', 1)[-1],
                'region': _md(MD + '/computeMetadata/v1/instance/zone', h)[0].rsplit('/', 1)[-1]}

    def azure():
        d = json.loads(_md(MD + '/metadata/instance/compute?api-version=2021-02-01', {'Metadata': 'true'})[0])
        return {'type': d['vmSize'], 'region': d['location']}

    def oci():
        d = json.loads(_md(MD + '/opc/v2/instance/', {'Authorization': 'Bearer Oracle'})[0])
        sc = d.get('shapeConfig') if isinstance(d.get('shapeConfig'), dict) else {}
        return {'type': d['shape'], 'region': d.get('canonicalRegionName') or d.get('region', ''),
                'ocpus': sc.get('ocpus'), 'memory_gb': sc.get('memoryInGBs')}

    probes = {'aws': aws, 'gcp': gcp, 'azure': azure, 'oci': oci}
    want = C['CLOUD'].lower()
    _CLOUD.update({'cloud': want if want else 'other', 'type': '', 'region': ''})
    for name in ([want] if want in probes else [] if want else list(probes)):
        try:
            got = probes[name]()
        except Exception:
            got = None
        if got:
            _CLOUD.update(cloud=name, **got)
            break
    if _CLOUD['cloud'] == 'other' and want in ('', 'other'):   # the installer writes "other" on a VPS
        try:
            p = provider_guess()
        except Exception:
            p = ''
        if p:
            _CLOUD.update(cloud=p, type=_dmi('product_name'))
    return _CLOUD


def machine_kind():
    """bare metal, a virtual machine (kvm, xen, microsoft, ...), or a container."""
    rc, text = sh('systemd-detect-virt 2>/dev/null', 10)
    v = text.strip().splitlines()[0] if text.strip() else ''
    if v == 'none':
        return 'bare metal'
    return f'virtual machine ({v})' if v else 'not known (no systemd-detect-virt)'


ADVICE = {
    'aws': ['Off-site copies: an S3 bucket (--s3-bucket NAME --region REGION); give the instance a role that may '
            'write to it, and no keys are needed.',
            'Running cost: estimated from AWS\'s published prices.'],
    'gcp': ['Off-site copies: a Cloud Storage bucket through its S3 interoperability: S3_BUCKET, '
            'S3_ENDPOINT=https://storage.googleapis.com, AWS_REGION=auto, and an HMAC key (a service account\'s) '
            'as AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in .env.',
            'SSH: with OS Login, --login-user is your OS Login name (for example you_example_com).',
            'Running cost: from the Cloud Billing Catalog API with a read-only API key (GCP_BILLING_KEY in .env).'],
    'azure': ['Off-site copies: BACKUP_REMOTE=azure in guard.conf and a container SAS URL (read, create, write) '
              'as BACKUP_REMOTE_URL in .env.',
              'SSH: the image\'s admin user is usually azureuser.',
              'Running cost: from the Azure Retail Prices API (no key needed).'],
    'oci': ['Off-site copies: BACKUP_REMOTE=oci-par in guard.conf and a bucket pre-authenticated request URL '
            '(objects read and write) as BACKUP_REMOTE_URL in .env; or the S3 compatibility API with a customer '
            'secret key (S3_ENDPOINT=https://NAMESPACE.compat.objectstorage.REGION.oraclecloud.com).',
            'Firewall: Oracle\'s Ubuntu images keep their own rules in /etc/iptables/rules.v4; host-guard adds to them.',
            'Running cost: from Oracle\'s public price list (no key needed).'],
    'other': ['Off-site copies: any S3-compatible store (Cloudflare R2, Backblaze B2, Wasabi, MinIO, Hetzner) '
              'with S3_BUCKET, S3_ENDPOINT and its keys in .env; Azure Blob or an OCI pre-authenticated URL work too.',
              'Running cost: from the provider\'s own plan list where it publishes one (Linode, Vultr, OVHcloud; '
              'DigitalOcean and Hetzner with a read-only token in .env), else enter it once: hostguard setup.'],
}


def whereami():
    """Where host-guard runs and what fits there. --short prints only the cloud name."""
    c = cloud_info()
    if '--short' in sys.argv:
        print(c['cloud'])
        return
    print(f'Cloud: {cloud_text()}')
    print(f'Machine: {machine_kind()}')
    for line in ADVICE.get(c['cloud'], ADVICE['other']):
        print(f'  - {line}')


def cloud_text():
    c = cloud_info()
    where = ', '.join(x for x in (c['type'], c['region']) if x)
    return CLOUD_NAMES.get(c['cloud'], c['cloud']) + (f' ({where})' if where else '')


def price_files(region):
    """AWS's public price files for the region (cached a day): EC2 on-demand Linux, EBS, data
    transfer, VPC (public IPv4), S3, Lightsail. {} entries when not reachable."""
    cache = load('prices.json')
    if cache.get('region') == region and now() - cache.get('at', 0) < 86400:
        return cache
    name = REGIONS.get(region, region)
    q = urllib.parse.quote(name)
    files = {'ec2': f'ec2/USD/current/ec2-ondemand-without-sec-sel/{q}/Linux/index.json',
             'ebs': 'ec2/USD/current/ebs.json', 'transfer': 'datatransfer/USD/current/datatransfer.json',
             'vpc': 'vpc/USD/current/vpc.json', 's3': 's3/USD/current/s3.json',
             'lightsail': 'lightsail/USD/current/lightsail.json'}
    out_ = {'region': region, 'at': now(), 'published': None}
    for key, rel in files.items():
        try:
            d = get_json(C['PRICES_URL'].rstrip('/') + '/' + rel, timeout=60)
            out_[key] = d.get('regions', {}).get(name, {})
            out_['published'] = out_['published'] or d.get('manifest', {}).get('hawkFilePublicationDate')
        except Exception:
            out_[key] = {}
    out_['ec2'] = {v['Instance Type']: {'price': float(v['price']), 'vcpu': int(v.get('vCPU', 0) or 0),
                                        'mem_gb': float(str(v.get('Memory', '0')).split()[0] or 0)}
                   for v in out_['ec2'].values() if v.get('Instance Type') and v.get('price')}
    if any(out_[k] for k in files):
        save(out_, 'prices.json')
    return out_


def rate(table, *words, default=None):
    """The first price in a price-file region whose name has every word."""
    for k, v in (table or {}).items():
        if all(w.lower() in k.lower() for w in words):
            try:
                return float(v['price'])
            except (KeyError, ValueError):
                pass
    return default


def lightsail_bundles(table):
    out_ = []
    for k, v in (table or {}).items():
        m = re.match(r'Lightsail Instance Bundle ([\d.]+)GB Linux (\d+)GB Storage (\d+) vCPU ([\d.]+)GB Memory ([\d ]+)TB Quota', k)
        if m and 'IPv6' not in k:
            out_.append({'name': f'{m.group(1)} GB', 'vcpu': int(m.group(3)), 'mem_gb': float(m.group(4)),
                         'disk_gb': int(m.group(2)), 'transfer_tb': float(m.group(5).replace(' ', '.')),
                         'month': round(float(v['price']) * 730, 2)})
    return sorted(out_, key=lambda b: b['month'])


def usage_stats(hours=24):
    u = load('usage.json')
    ss = [x for x in u.get('samples', []) if x['t'] > now() - hours * 3600]
    if not ss:
        return None
    cpus = [x['cpu'] for x in ss if x.get('cpu') is not None]
    tx = 0
    for a, b in zip(ss, ss[1:], strict=False):
        tx += b['tx'] - a['tx'] if b['tx'] >= a['tx'] else b['tx']        # a counter reset: a reboot
    span_h = max(1e-6, (ss[-1]['t'] - ss[0]['t']) / 3600) if len(ss) > 1 else 0
    svc = {}
    for x in ss:
        for k, (c, mb) in x.get('svc', {}).items():
            a = svc.setdefault(k, [0.0, 0.0, 0])
            a[0], a[1], a[2] = a[0] + c, a[1] + mb, a[2] + 1
    return {'samples': len(ss), 'span_h': span_h,
            'cpu_avg': round(sum(cpus) / len(cpus), 1) if cpus else None, 'cpu_peak': max(cpus) if cpus else None,
            'mem_avg': round(sum(x['mem'] for x in ss) / len(ss), 1), 'mem_peak': max(x['mem'] for x in ss),
            'mem_total_mb': u.get('mem_total_mb'), 'disk_gb': ss[-1]['disk_gb'],
            'egress_gb_day': round(tx / 1e9 * (24 / span_h), 3) if span_h else 0.0,
            'svc': {k: (round(a[0] / a[2], 2), round(a[1] / a[2], 1)) for k, a in svc.items()}}


def ebs_gb():
    if C['EBS_GB']:
        return float(C['EBS_GB'])
    rc, text = sh('lsblk -b -dn -o SIZE,TYPE', 10)
    total = sum(int(a) for a, b in (line.split() for line in text.splitlines() if len(line.split()) == 2) if b == 'disk')
    return round(total / 1024 ** 3, 1) if total else round(shutil.disk_usage('/').total / 1024 ** 3, 1)


def cost_estimate():
    """What the server costs, from the published prices and the measured usage. AWS here; every
    other provider from its own price list, or the price an admin entered (guard/pricing.py)."""
    if cloud_info()['cloud'] != 'aws':
        return pricing_module().estimate(this())
    on_aws = True
    itype = C['INSTANCE_TYPE'] or (imds('instance-type') if on_aws else '') or ''
    region = C['AWS_REGION'] or 'ap-south-1'
    pf = price_files(region) if on_aws else {}
    spec = pf.get('ec2', {}).get(itype, {})
    hour = float(C['PRICE_HOUR']) if C['PRICE_HOUR'] else spec.get('price')
    live = bool(spec) and not C['PRICE_HOUR']
    ebs_p = rate(pf.get('ebs'), 'Storage General Purpose gp3 GB Mo', default=float(C['PRICE_EBS_GB_MONTH']))
    egress_p = rate(pf.get('transfer'), 'DataTransfer External Outbound Next 10 TB', default=float(C['PRICE_EGRESS_GB']))
    ipv4_p = rate(pf.get('vpc'), 'In use Public IPv4', default=float(C['PRICE_IPV4_HOUR']))
    s3_p = rate(pf.get('s3'), 'Standard Storage First 50 TB', default=float(C['PRICE_S3_GB_MONTH']))
    public = C['PUBLIC_IPV4'] == 'yes' or (C['PUBLIC_IPV4'] == 'auto' and on_aws and bool(imds('public-ipv4')))
    use = usage_stats() or {}
    disk = ebs_gb()
    b = load().get('backup', {})
    s3_gb = (b.get('bytes', 0) / 1e9) * int(C['S3_RETENTION_DAYS']) if remote_kind() == 's3' else 0.0
    month_h = 730.0
    lines = {
        'instance': (hour or 0) * month_h,
        'disk (EBS gp3)': disk * ebs_p,
        'public IPv4': ipv4_p * month_h if public else 0.0,
        'internet egress': max(0.0, use.get('egress_gb_day', 0.0) * 30.4) * egress_p,
        'backups (S3)': s3_gb * s3_p,
    }
    month = sum(lines.values())
    svc = use.get('svc') or {}
    cpu_sum = sum(c for c, _ in svc.values()) or 1
    mem_sum = sum(m for _, m in svc.values()) or 1
    share = {k: 0.5 * c / cpu_sum + 0.5 * m / mem_sum for k, (c, m) in svc.items()}
    machine = lines['instance'] + lines['disk (EBS gp3)']
    per_service = sorted(((k, round(machine * v, 2)) for k, v in share.items()), key=lambda x: -x[1])
    ideas = []
    if spec:
        same = [(t, v) for t, v in pf['ec2'].items() if t.startswith('t4g.') and v['vcpu'] == spec['vcpu']
                and v['mem_gb'] == spec['mem_gb']]
        if same and not itype.startswith('t4g.') and same[0][1]['price'] < hour:
            t, v = same[0]
            ideas.append(f'Graviton {t} (same {v["vcpu"]} vCPU, {v["mem_gb"]:g} GB): ${v["price"] * month_h:.2f} a month for the '
                         f'instance instead of ${hour * month_h:.2f}; first check that every image in the stack has '
                         'an arm64 build (EdgeShell\'s has)')
        peak_mem_gb = (use.get('mem_peak') or 0) / 100 * (use.get('mem_total_mb') or 0) / 1024
        if use.get('cpu_peak') is not None and use['cpu_peak'] < 40 and peak_mem_gb and peak_mem_gb < spec['mem_gb'] / 2:
            smaller = sorted(((t, v) for t, v in pf['ec2'].items() if t.split('.')[0] == itype.split('.')[0]
                              and v['mem_gb'] >= peak_mem_gb * 1.5 and v['price'] < hour), key=lambda x: x[1]['price'])
            if smaller:
                t, v = smaller[0]
                ideas.append(f'Smaller: peak CPU {use["cpu_peak"]}%, peak memory {peak_mem_gb:.1f} GB of {spec["mem_gb"]:g}; '
                             f'{t} ({v["mem_gb"]:g} GB) is ${v["price"] * month_h:.2f} a month')
        fits = [x for x in lightsail_bundles(pf.get('lightsail')) if x['vcpu'] >= spec['vcpu'] and x['mem_gb'] >= spec['mem_gb']]
        if fits:
            x = fits[0]
            ideas.append(f'Lightsail {x["name"]} plan ({x["vcpu"]} vCPU, {x["mem_gb"]:g} GB, {x["disk_gb"]} GB disk, '
                         f'{x["transfer_tb"]:g} TB transfer and a public IPv4 included): ${x["month"]:.2f} a month, '
                         f'against ${month:.2f} here')
    ideas.append('Savings Plans or reserved instances lower the instance price for a 1 or 3 year commitment '
                 '(AWS Pricing Calculator)')
    src = (f'AWS list prices published {pf["published"][:10]}' if pf.get('published')
           else 'configured prices (AWS price files not reachable)')
    return {'instance_type': itype or 'unknown', 'region': region, 'spec': spec, 'live_prices': live,
            'priced': True, 'provider': 'AWS', 'currency': 'USD', 'note': '',
            'heading': f'estimate, {src}, {region}',
            'published': pf.get('published'), 'month': round(month, 2), 'day': round(month / 30.4, 2),
            'lines': {k: round(v, 2) for k, v in lines.items()}, 'per_service': per_service, 'use': use,
            'disk_gb': disk, 'public_ipv4': public, 'ideas': ideas,
            'rates': {'hour': hour, 'ebs_gb_month': ebs_p, 'egress_gb': egress_p, 'ipv4_hour': ipv4_p,
                      's3_gb_month': s3_p}}


def money(amount, currency='USD'):
    sym = {'USD': '$', 'EUR': 'EUR ', 'GBP': 'GBP ', 'INR': 'Rs '}.get(currency, f'{currency} ')
    inr = f' (Rs {amount * float(C["USD_INR"]):,.0f})' if C['USD_INR'] and currency == 'USD' else ''
    return f'{sym}{amount:,.2f}{inr}'


def cost_text(nodes=None):
    e = cost_estimate()
    u = e['use']
    if not e['priced']:
        return ('== Running cost\n'
                f'This server runs on {cloud_text()}. No official price list could be read for it'
                + (f' ({e["note"]})' if e.get('note') else '') + '. Enter what it costs once: '
                'sudo hostguard setup --provider NAME --monthly PRICE [--currency USD]'), e
    cur = e.get('currency', 'USD')
    spec = e['spec']
    aws = e.get('provider') == 'AWS'
    parts = [f'== Running cost ({e["heading"]})']
    if e.get('note'):
        parts.append(f'Note: {e["note"]}')
    parts.append(f'{"Instance" if aws else "Machine"} {e["instance_type"]}'
                 + (f' ({spec["vcpu"]} vCPU, {spec["mem_gb"]:g} GB)' if spec else '')
                 + (f' at ${e["rates"]["hour"] or 0:.4f}/h' if aws else '')
                 + f', disk {e["disk_gb"]:g} GB' + (f', public IPv4 {"yes" if e["public_ipv4"] else "no"}' if aws else ''))
    parts.append(f'Per day {money(e["day"], cur)}, per month {money(e["month"], cur)}')
    parts += [f'  {k:<16} {money(v, cur)} a month' for k, v in e['lines'].items()]
    if nodes:
        parts.append(f'Per managed node: {money(e["month"] / nodes, cur)} a month ({nodes} nodes)')
    if u:
        parts.append(f'Usage (24 h): CPU avg {u["cpu_avg"]}% peak {u["cpu_peak"]}%, memory avg {u["mem_avg"]}% '
                     f'peak {u["mem_peak"]}%, disk used {u["disk_gb"]} GB, internet egress {u["egress_gb_day"]} GB/day')
    if e['per_service']:
        parts.append('Instance and disk by service (half CPU, half memory share):')
        parts += [f'  {k:<14} {money(v, cur)} a month   (CPU {u["svc"][k][0]}%, memory {u["svc"][k][1]:.0f} MB)'
                  for k, v in e['per_service']]
    if e['ideas']:
        parts += ['Where it could cost less:'] + ['  ' + i for i in e['ideas']]
    return '\n'.join(parts), e


def cost():
    text, e = cost_text()
    s = load()
    s['cost'] = {'at': now(), 'month': e['month'], 'day': e['day'], 'instance_type': e['instance_type']}
    save(s)
    print(text)


# ---------------------------------------------------------------- daily report
def ago(t):
    if not t:
        return 'never'
    h = (now() - t) / 3600
    return f'{h * 60:.0f} min ago' if h < 1 else f'{h:.0f} h ago' if h < 48 else f'{h / 24:.0f} days ago'


def _meminfo():
    try:
        m = {}
        for line in open('/proc/meminfo'):
            k, v = line.split(':', 1)
            m[k] = int(v.split()[0]) / 1048576
        return m['MemTotal'], m['MemAvailable']
    except (OSError, KeyError, ValueError):
        return None


def _uptime():
    try:
        days = float(open('/proc/uptime').read().split()[0]) / 86400
        load_ = open('/proc/loadavg').read().split()[:3]
        return f'{days:.0f} days' if days >= 1 else f'{days * 24:.0f} h', ' / '.join(load_)
    except (OSError, ValueError, IndexError):
        return None, None


def report_text():
    s, day = load(), now() - 86400
    glance = []                                   # (area, OK | ATTENTION, detail)

    def mark(area, ok, detail):
        glance.append((area, 'OK' if ok else 'ATTENTION', detail))

    up, load_ = _uptime()
    head = [f'Server: {C["SITE"]}', f'Runs on: {cloud_text()}', f'Report time: {stamp()}']
    head += [f'Up for: {up}', f'Load (1/5/15 min): {load_}'] if up else []

    parts = ['== Memory and disk']
    mem, used = _meminfo(), None
    mem_ok = True
    if mem:
        total, avail = mem
        used = 100 - avail * 100 / total
        parts.append(f'Memory used: {used:.0f}% ({total - avail:.1f} of {total:.1f} GB)')
        mem_ok = avail * 100 / total >= float(C['MEM_FREE_MIN'])
    du = shutil.disk_usage('/')
    disk = int(du.used * 100 / du.total)
    folder = out('du -sh ' + C['BACKUP_DIR'] + ' 2>/dev/null').split('\t')[0]
    parts += [f'Root disk used: {disk}% ({du.free / 1e9:.0f} GB free of {du.total / 1e9:.0f} GB)',
              f'Backups folder: {folder or "empty"}']
    mark('Memory and disk', mem_ok and disk < int(C['DISK_WARN']),
         f'disk {disk}% used' + (f', memory {used:.0f}% used' if used is not None else ''))

    rows = containers()
    bad = [r['service'] for r in rows if r.get('service') not in ONE_SHOT and
           (r.get('state') != 'running' or r.get('health') == 'unhealthy')]
    if C['STACK_DIR']:
        parts += ['', '== Containers'] + [f'  {r["service"]:<14}  {r["status"]}' for r in rows]
        live = [r for r in rows if r.get('service') not in ONE_SHOT]      # one-shot setup containers exit by design
        mark('Containers', not bad, f'{len(live) - len(bad)} of {len(live)} services running'
             + (f'; not well: {", ".join(bad)}' if bad else ''))

    st, fleet, alerts = api('/status'), api('/fleet/summary'), api('/alerts')
    if st:
        parts += ['', '== EdgeShell']
    if st and 'error' not in st:
        parts.append(f'Version {st.get("version")}, nodes online {st["nodes"]["online"]} of {st["nodes"]["total"]}')
        if fleet and 'fleet' in fleet:
            parts += [f'  {c["name"]:<20}  {c["online"]}/{c["total"]} online  availability {c.get("availability_percent")}%'
                      for c in fleet.get('categories', [])]
        crit = 0
        if alerts and 'summary' in alerts:
            a = alerts['summary']
            crit = a.get('critical', 0)
            parts.append(f'Open alerts: {a.get("critical", 0)} critical, {a.get("warning", 0)} warning on '
                         f'{a.get("nodes", 0)} node(s)')
        mark('EdgeShell', not crit, f'{st.get("version")}, {st["nodes"]["online"]}/{st["nodes"]["total"]} nodes online'
             + (f', {crit} critical node alert(s)' if crit else ''))
    elif st:
        parts.append(f'API: {st.get("error")}')

    ok, detail = replication()
    if ok is not None:
        parts += ['', '== Database replica', f'Replication: {detail}']
        mark('Database replication', ok, detail)

    b, rt = s.get('backup', {}), s.get('restore_test', {})
    fresh = bool(b.get('at')) and now() - b['at'] < float(C['BACKUP_MAX_AGE_H']) * 3600
    parts += ['', '== Backups', f'Last backup: {b.get("name", "none")} ({ago(b.get("at"))}, '
              f'{b.get("bytes", 0) // 1024} KB, off-site copy: {b.get("remote") or ("s3" if b.get("s3") else "no")})',
              f'Restore test: {"PASSED" if rt.get("ok") else "not passed yet"} ({ago(rt.get("at"))})']
    mark('Backups', (fresh and rt.get('ok', True)) if backup_configured() else False, f'last {ago(b.get("at"))}, restore test '
         + ('passed' if rt.get('ok') else 'not run yet' if not rt else 'FAILED'))

    rc, ssh_fail = sh("journalctl -u ssh -u sshd --since -24h -o cat 2>/dev/null | grep -cE 'Invalid user|"
                      "authentication failure|Failed password|Connection closed by authenticating'")
    jails = fail2ban()
    day_bans = [x for x in s.get('ban_log', []) if x['at'] > day]
    find = [f['text'] for f in s.get('findings', []) if f['at'] > day]
    parts += ['', '== Security (24 h)', f'SSH failed attempts: {ssh_fail.strip() or 0}',
              f'Addresses banned: {len(day_bans)}',
              'Banned now (since start): ' + (', '.join(f'{j} {v["now"]} ({v["total"]})' for j, v in jails.items())
                                             or 'fail2ban not running (run install.sh again)'),
              f'Host watch: {len(find)} finding(s)'] + ['  ' + f for f in find[:10]]
    upd = [x for x in s.get('explained', []) if x['at'] > day]
    if upd:
        parts += [f'Changed by updates (no alert): {len(upd)} file(s)'] + [f'  {x["file"]}: {x["why"]}' for x in upd[:10]]
    if s.get('lockdown'):
        parts.append(f'LOCKDOWN since {stamp(s["lockdown"]["at"])}: {s["lockdown"]["reason"]}')
    mark('Intrusion watch', not find and not s.get('lockdown'),
         f'{len(find)} finding(s), {len(day_bans)} address(es) banned' + (', LOCKDOWN' if s.get('lockdown') else ''))

    items = [f['text'] for f in s.get('feed_items', []) if f['at'] > day]
    parts += ['', '== Early warning (24 h)', f'New items: {len(items)} (last check {ago(s.get("feeds", {}).get("at"))})']
    parts += ['  ' + i for i in items[:15]]
    urgent = s.get('feeds', {}).get('urgent', 0)
    mark('Early warning', not urgent, f'{len(items)} new notice(s)' + (f', {urgent} urgent' if urgent else ''))

    upg = out("grep -h 'Packages that will be upgraded' /var/log/unattended-upgrades/unattended-upgrades.log "
              "2>/dev/null | tail -3")
    pend = out("apt list --upgradable 2>/dev/null | grep -c upgradable")
    reboot = os.path.exists('/var/run/reboot-required')
    parts += ['', '== Updates', f'Pending: {pend}', 'Recently applied: ' + (upg or 'none logged'),
              'Reboot: needed, done in the maintenance window after a backup' if reboot else 'Reboot: not needed']
    mark('Updates', not reboot, f'{pend} pending' + (', reboot in the maintenance window' if reboot else ''))

    sc = s.get('scan', {})
    parts += ['', '== Last weekly scan', f'Ran: {ago(sc.get("at"))}'] + ['  ' + x for x in sc.get('lines', [])]
    try:
        nodes = st['nodes']['total'] if st and 'error' not in st else None
        ctext, e = cost_text(nodes)
        parts += [''] + ctext.splitlines()
        s2 = load()
        s2['cost'] = {'at': now(), 'month': e['month'], 'day': e['day'], 'instance_type': e['instance_type']}
        save(s2)
    except Exception as ex:
        parts += ['', f'== Running cost: not available ({str(ex)[:120]})']
    sent = [m for m in load('mail-log.json').get('sent', []) if m['at'] > day]
    parts += ['', f'== Mails in 24 h: {len(sent)}'] + [f'  {stamp(m["at"])[11:16]}  {m["subject"]}' for m in sent[-15:]]
    held = [h for h in load('mail-log.json').get('held_log', []) if h['at'] > day]
    if held:
        by_cat = {}
        for h in held:
            by_cat[h['category']] = by_cat.get(h['category'], 0) + 1
        parts += [f'Held back by flood protection: {len(held)} ('
                  + ', '.join(f'{c} {n}' for c, n in sorted(by_cat.items())) + ')']

    if envelope_on():
        try:
            parts += envelope_module().report_lines(this())
        except Exception as ex:
            parts += ['', f'== Security envelope: not available ({str(ex)[:120]})']
    problems = [v.get('subject', k) for k, v in sorted(load('alerts.json').items())]
    top = head + ['', '== At a glance'] + [f'  {a:<22}  {st_}  {d}' for a, st_, d in glance]
    if problems:
        top += ['', '== Needs attention'] + ['  ' + p for p in problems]
    return '\n'.join(str(p) for p in top + [''] + parts)


def report():
    text = report_text()
    open_problems = len(load('alerts.json'))
    mail('Daily report' + (f': {open_problems} open problem(s)' if open_problems else ': all good'), text,
         level='daily', category='Daily report')
    print(text)


def status():
    s = load()
    print(json.dumps({k: s.get(k) for k in ('health', 'bans', 'watch', 'feeds', 'scan', 'backup', 'restore_test',
                                            'lockdown')}, indent=1, default=str))
    print('open problems:', list(load('alerts.json')))


STATUS_KEYS = ('health', 'bans', 'watch', 'feeds', 'scan', 'backup', 'restore_test', 'lockdown')


def scrub(value, secret_values):
    """A copy of value with every secret value replaced and every secret-named key dropped."""
    if isinstance(value, dict):
        return {k: scrub(v, secret_values) for k, v in value.items()
                if not any(s.lower() in str(k).lower() for s in ('password', 'passphrase', 'secret', 'token', '_key'))}
    if isinstance(value, list):
        return [scrub(v, secret_values) for v in value]
    if isinstance(value, str):
        for s in secret_values:
            value = value.replace(s, '[hidden]')
    return value


def export_sources():
    """The advisory sources for the panel's Sources page: what each is, and whether it reads."""
    try:
        st = peek('shield.json')
        read = st.get('sources', {})
        return [{'id': x['id'], 'name': x['name'], 'url': x['url'], 'kind': x['kind'], 'fmt': x.get('fmt', ''),
                 'added': bool(x.get('added')), 'by': x.get('by', ''), 'ok_at': read.get(x['id'], {}).get('ok_at'),
                 'failing': bool(read.get(x['id'], {}).get('fail')), 'error': read.get(x['id'], {}).get('error', '')}
                for x in shield_module().all_sources(st)]
    except Exception as e:                                   # never let the advisories stop the export
        print(f'export: sources not listed ({e})')
        return []


def export_advisories():
    """Open Critical and Moderate findings for the panel's Advisories page (ids, no plans)."""
    try:
        known = peek('shield.json').get('known', {})
        rows = [{'id': k, 'tier': v['tier'], 'status': v['status'], 'name': v['name'], 'where': v['where'],
                 'vuln': v['vuln'], 'fixable': bool(v.get('plan')), 'due': v.get('due'), 'held_by': v.get('held_by', '')}
                for k, v in known.items() if v.get('status') in ('open', 'held', 'not applied', 'rolled back')
                and v.get('tier') in ('Critical', 'Moderate')]
        return sorted(rows, key=lambda r: (r['tier'] != 'Critical', r['name']))[:60]
    except Exception as e:
        print(f'export: advisories not listed ({e})')
        return []


def export_approvals():
    try:
        return approvals_module().export(this())
    except Exception as e:
        print(f'export: approvals not listed ({e})')
        return {'waiting': [], 'log': []}


def host_metrics():
    """Load, memory, disk and uptime for the dashboard's gauges (cheap reads, no tools)."""
    out = {'cpus': os.cpu_count() or 1}
    try:
        out['load1'], out['load5'], out['load15'] = os.getloadavg()
    except OSError:
        pass
    try:
        mem = dict(line.split(':', 1) for line in open('/proc/meminfo', encoding='utf-8') if ':' in line)
        out['mem_total'] = int(mem['MemTotal'].split()[0]) * 1024
        out['mem_avail'] = int(mem['MemAvailable'].split()[0]) * 1024
        out['swap_total'] = int(mem.get('SwapTotal', '0 kB').split()[0]) * 1024
        out['swap_free'] = int(mem.get('SwapFree', '0 kB').split()[0]) * 1024
    except (OSError, KeyError, ValueError):
        pass
    try:
        du = shutil.disk_usage('/')
        out['disk_total'], out['disk_used'] = du.total, du.used
    except OSError:
        pass
    try:
        out['uptime'] = float(open('/proc/uptime', encoding='utf-8').read().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return out


def export_platform():
    """Where the server runs, kept a day (the provider guess may wait on reverse lookups)."""
    p = load('platform.json')
    if not p.get('cloud') or now() - float(p.get('at') or 0) > 86400:
        c = cloud_info()
        p = {'at': now(), 'cloud': c.get('cloud', 'other'), 'type': c.get('type', ''), 'region': c.get('region', '')}
        save(p, 'platform.json')
    return dict(p, name=CLOUD_NAMES.get(p['cloud'], p['cloud']))


OPEN_STATUS = ('open', 'held', 'not applied', 'rolled back')


def _safe(fn, default):
    try:
        return fn()
    except Exception as e:                                   # one part never stops the export
        print(f'export: {fn.__name__} failed ({e})')
        return default


def export_gui():
    """What the dashboard draws: bans now and their history, intrusion and host-change events,
    findings by tier, the bulletins, where the server runs and how loaded it is. No secrets."""
    out = {}
    parts = {
        'platform': export_platform, 'host': host_metrics,
    }
    for k, fn in parts.items():
        try:
            out[k] = fn()
        except Exception as e:                               # one missing part never stops the export
            print(f'export: {k} not listed ({e})')
    s = peek()
    # the bans as the 5-minute check last read them: the export runs every minute and starts no
    # fail2ban-client (each one is a Python process of its own)
    counts = s.get('jail_counts', {})
    out['jails'] = {j: {'now': counts.get(j, {}).get('now', len(ips)), 'total': counts.get(j, {}).get('total', len(ips)),
                        'ips': ips[:300]} for j, ips in (s.get('banned') or {}).items()}
    out['ban_log'] = s.get('ban_log', [])[-500:]
    out['events'] = s.get('findings', [])[-100:]
    out['explained'] = s.get('explained', [])[-50:]
    try:
        st = peek('shield.json')
        known = st.get('known', {})
        tiers, statuses = {}, {}
        for v in known.values():
            statuses[v.get('status', '?')] = statuses.get(v.get('status', '?'), 0) + 1
            if v.get('status') in OPEN_STATUS:
                tiers[v.get('tier', '?')] = tiers.get(v.get('tier', '?'), 0) + 1
        last = {k: v for k, v in (st.get('last') or {}).items() if isinstance(v, (int, float, str))}
        out['shield'] = {'tiers': tiers, 'statuses': statuses, 'last': last}
        keep = ('at', 'source', 'sid', 'title', 'link', 'cves', 'platform', 'action', 'made', 'named', 'top', 'summary')
        out['bulletins'] = [{k: b.get(k) for k in keep} for b in st.get('bulletins', [])[-150:]]
    except Exception as e:
        print(f'export: shield summary not listed ({e})')
    return out


def export():
    """Write what the panel shows (no secrets) to EXPORT_FILE, readable by the panel's group.
    The panel runs unprivileged and never reads host-guard's own state or .env."""
    target = C['EXPORT_FILE']
    _PEEK.clear()                                            # fresh reads for this export
    s = peek()
    data = {'site': C['SITE'], 'generated': now(),
            **{k: s.get(k) for k in STATUS_KEYS},
            'open_problems': [{'key': k, 'subject': v.get('subject', ''), 'at': v.get('at')}
                              for k, v in sorted(peek('alerts.json').items())],
            'mails': peek('mail-log.json').get('sent', [])[-200:], 'sources': export_sources(),
            'advisories': export_advisories(), 'approvals': export_approvals(), 'gui': export_gui(),
            'mail_setup': _safe(export_mail, {}),
            'reboot_needed': os.path.exists('/var/run/reboot-required'),
            'intel': load('intel.json').get('done', [])[-50:],                 # what edge-intelligence's actions did (0.6.0)
            'envelope': _safe(lambda: envelope_module().export_part(this()), {}) if envelope_on() else {}}   # 0.7
    data = scrub(json.loads(json.dumps(data, default=str)), [C[k] for k in SECRETS if len(C[k]) >= 6])
    os.makedirs(os.path.dirname(target), exist_ok=True)
    tmp = target + '.tmp'
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o640), 'w', encoding='utf-8') as f:
        json.dump(data, f, sort_keys=True, separators=(',', ':'))   # compact: the dashboard polls it
    group = C['EXPORT_GROUP']
    if group and hasattr(os, 'chown'):
        try:
            import grp
            os.chown(tmp, 0, grp.getgrnam(group).gr_gid)
        except (KeyError, PermissionError, ImportError):
            pass
    os.replace(tmp, target)
    print(f'exported to {target}')


# ---------------------------------------------------------------- the panel's sign-in mails (root)
OUTBOX_NAME = re.compile(r'^\d{10,16}-[0-9a-f]{16}\.json$')
CHANGE_ID = re.compile(r'[0-9a-f]{32}')
SOURCE_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')


def change_summary(ch):
    """Root's own words for a dashboard change (never the panel's), or '' when it is not one."""
    if not isinstance(ch, dict):
        return ''
    a = ch.get('action')
    if a == 'approve':
        verb, target = str(ch.get('verb', '')), str(ch.get('target', ''))
        if verb == 'reboot' and target == 'now':
            return 'approve a reboot of the server now (a reboot needs two admins)'
        if verb in ('fix', 'hold') and re.fullmatch(r'[0-9a-f]{8}', target):
            v = load('shield.json').get('known', {}).get(target)
            if not v:
                return ''
            return (f'{"fix now" if verb == "fix" else "hold the automatic fix of"} {v["name"]} on {v["where"]}, '
                    f'{v["vuln"]} (finding {target})')
        return ''
    if a == 'add':
        name, url, fmt = str(ch.get('name', '')), str(ch.get('url', '')), ch.get('fmt', 'feed')
        if not name or len(name) > 80 or re.search(r'[\x00-\x1f\x7f]', name) or fmt not in ('feed', 'page'):
            return ''
        if not url.startswith('https://') or len(url) > 400 or re.search(r'[\s<>"\x00-\x1f\x7f]', url):
            return ''
        return f'add the {"web page" if fmt == "page" else "feed"} "{name}" at {url} as an advisory source'
    if a == 'remove' and SOURCE_ID.fullmatch(str(ch.get('id', ''))):
        return f'remove the advisory source {ch["id"]}'
    if a in ('recipient-add', 'recipient-remove', 'smtp'):
        return _mail_change_summary(ch)
    if a in ('ban', 'unban'):
        jail, ip = str(ch.get('jail', '')), ban_address(ch.get('ip', ''))
        if jail not in C['JAILS'].split() or not ip:
            return ''
        if a == 'ban':
            return f'ban {ip} in the fail2ban jail {jail} (for that jail\'s ban time)'
        return f'unban {ip} from the fail2ban jail {jail}'
    return ''


def ban_address(value):
    """The address as fail2ban takes it, or '' unless it is one address on the internet (a
    private, local or reserved one is never banned or unbanned from the dashboard)."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return ''
    return str(ip) if ip.is_global else ''


def change_code(cid, email, nonce, ch):
    """The 6-digit code for one change of one admin, derived from root's key: the panel never
    sees it, and it confirms only exactly this change."""
    key = approvals_module()._key(this())
    d = hmac.new(key, json.dumps([cid, email, nonce, ch], sort_keys=True).encode(), hashlib.sha256).digest()
    return str(int.from_bytes(d[:8], 'big') % 10 ** 6).zfill(6)


def _apply_change(ch, email, secret=''):
    """A dashboard change its admin confirmed with root's code."""
    if ch['action'] in ('recipient-add', 'recipient-remove', 'smtp'):
        return _apply_mail_change(ch, email, secret)
    if ch['action'] == 'approve':
        ok, msg = approvals_module().approve(this(), str(ch.get('verb', '')), str(ch.get('target', '')), email, 'dashboard')
        if ok and 'another admin' not in msg:
            mail(subject=f'Approved on the dashboard: {ch.get("verb")} {ch.get("target")} ({email})', category='Approval',
                 level='alert', body=f'{email} approved it on the dashboard.\nResult: {msg}\n\n'
                 'Every approval is in the log:  sudo hostguard approvals')
        elif not ok:
            mail(subject='Dashboard approval not taken', category='Approval', level='info', to=[email],
                 body=f'Your approval did nothing: {msg}')
        return
    if ch['action'] in ('ban', 'unban'):
        jail, ip = str(ch['jail']), ban_address(ch['ip'])
        verb = 'banip' if ch['action'] == 'ban' else 'unbanip'
        rc, out = sh(f'fail2ban-client set {shlex.quote(jail)} {verb} {shlex.quote(ip)}', 20)
        done = 'Banned' if ch['action'] == 'ban' else 'Unbanned'
        mail(subject=f'{done} {ip} ({jail}) on the dashboard by {email}' if rc == 0 else f'Dashboard {verb} of {ip} failed',
             category='Attack', level='alert' if rc == 0 else 'info',
             body=f'{email} asked on the dashboard: {change_summary(ch)}.\nfail2ban said: {out.strip()[:300] or rc}\n\n'
             f'Undo on the server: sudo fail2ban-client set {jail} {"unbanip" if verb == "banip" else "banip"} {ip}')
        return
    sh_ = shield_module()
    st = load('shield.json')
    by = f'{email} (on the dashboard)'
    if ch['action'] == 'add':
        ok, msg = sh_.add_source(this(), st, ch.get('name', ''), ch.get('url', ''), ch.get('fmt', 'feed'), by=by)
    else:
        ok, msg = sh_.remove_source(this(), st, str(ch.get('id', '')), by=by)
    if not ok:
        mail(subject='Dashboard change not made', category='Advisory', level='info', to=[email],
             body=f'Your change was not made: {msg}')


# ---------------------------------------------------------------- mail settings from the dashboard
SMTP_HOST_RX = re.compile(r'[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,24}')
SMTP_PORTS = ('25', '465', '587', '2525')
MAIL_LIST_MAX = 20


def set_conf(key, value):
    """One KEY=value line of guard.conf, replaced in place (root only; never a secret)."""
    value = re.sub(r'[\r\n]', ' ', str(value)).strip()
    try:
        lines = open(CONF, encoding='utf-8').read().splitlines()
    except FileNotFoundError:
        lines = []
    lines = [x for x in lines if not x.startswith(key + '=')] + [f'{key}={value}']
    _write_private(CONF, '\n'.join(lines) + '\n', 0o600)
    C[key] = value


def set_env(key, value):
    """One secret in the .env file (0600, root), as install.sh keeps it."""
    try:
        lines = open(C['ENV_FILE'], encoding='utf-8').read().splitlines()
    except FileNotFoundError:
        lines = []
    lines = [x for x in lines if not x.startswith(key + '=')] + [f'{key}={value}']
    _write_private(C['ENV_FILE'], '\n'.join(lines) + '\n', 0o600)
    C[key] = value


def _write_private(target, text, mode):
    tmp = f'{target}.hg-new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, target)


def smtp_settings():
    """host, port and account of the outgoing mail, from /etc/msmtprc (the file msmtp reads)."""
    out = {'host': '', 'port': '', 'user': '', 'auth': True}
    try:
        for line in open(C['MSMTPRC'], encoding='utf-8'):
            k, _, v = line.strip().partition(' ')
            if k in ('host', 'port', 'user') and not out[k]:
                out[k] = v.strip()
            elif k == 'auth' and v.strip() == 'off':
                out['auth'] = False
    except OSError:
        pass
    return out


def write_msmtprc(host, port, user):
    """The msmtp account, as install.sh writes it: the password stays in .env."""
    _write_private(C['MSMTPRC'], (
        'defaults\nauth on\ntls on\ntls_trust_file /etc/ssl/certs/ca-certificates.crt\nlogfile /var/log/msmtp.log\n'
        f'account gmail\nhost {host}\nport {port}\nfrom {user}\nuser {user}\n'
        'passwordeval "sed -n \'s/^SMTP_PASSWORD=//p\' ' + C['ENV_FILE'] + '"\naccount default : gmail\n'), 0o600)


def mail_id(email):
    """A stable id for one address that names it to root only (the panel shows it masked)."""
    key = approvals_module()._key(this())
    return hmac.new(key, ('mail:' + email.lower()).encode(), hashlib.sha256).hexdigest()[:12]


def mask(email):
    user, _, dom = email.partition('@')
    return (user[:2] + '*' * max(1, len(user) - 2)) + '@' + dom


def export_mail():
    """The mail setup for the dashboard: masked addresses with their ids, the account, whether a
    password is set and when it changed. Never the password, never a whole address list."""
    st = load('mail-setup.json')
    smtp = smtp_settings()
    return {'levels': {k: [{'id': mail_id(a), 'masked': mask(a)} for a in addresses(C[v])] for k, v in LEVEL_KEYS.items()},
            'names': LEVEL_NAMES, 'actions': ACTION, 'smtp_host': smtp['host'], 'smtp_port': smtp['port'],
            'account': mask(smtp['user']) if EMAIL.match(smtp['user'] or '') else '', 'auth': smtp['auth'],
            'password_set': bool(C['SMTP_PASSWORD']), 'password_changed': st.get('password_changed'),
            'changed_by': st.get('changed_by', ''), 'last_test': st.get('last_test')}


def _mail_change_summary(ch):
    a = ch.get('action')
    lvl = str(ch.get('level', ''))
    if a == 'recipient-add' and lvl in LEVEL_KEYS and EMAIL.match(str(ch.get('email', ''))) and len(str(ch['email'])) <= 254:
        if len(addresses(C[LEVEL_KEYS[lvl]])) >= MAIL_LIST_MAX:
            return ''
        return f'add {ch["email"]} to the mail list {LEVEL_NAMES[lvl]}'
    if a == 'recipient-remove' and lvl in LEVEL_KEYS and re.fullmatch(r'[0-9a-f]{12}', str(ch.get('id', ''))):
        hit = [x for x in addresses(C[LEVEL_KEYS[lvl]]) if mail_id(x) == ch['id']]
        if not hit or (lvl == 'l1' and len(addresses(C['MAIL_TO'])) <= 1):
            return ''                                   # L1 never ends up empty: nobody would hear anything
        return f'remove {hit[0]} from the mail list {LEVEL_NAMES[lvl]}'
    if a == 'smtp':
        host, port, user = str(ch.get('host', '')), str(ch.get('port', '')), str(ch.get('user', ''))
        if not SMTP_HOST_RX.fullmatch(host) or port not in SMTP_PORTS or not EMAIL.match(user) or len(user) > 254:
            return ''
        same = smtp_same(ch)
        return (f'{"rotate the app password of" if same else "send the mail as"} {user} through {host}:{port}'
                + ('' if same else ' with a new app password') + ' (a test mail goes out at once; the old settings '
                'come back if it fails)')
    return ''


def smtp_same(ch):
    """Is this the mail server, port and account in use now? Only then may the app password
    already in .env stay: it is never sent to another server or for another account."""
    now_ = smtp_settings()
    return (now_['host'].lower() == str(ch.get('host', '')).lower() and now_['port'] == str(ch.get('port', ''))
            and now_['user'].lower() == str(ch.get('user', '')).lower())


def secret_ok(value):
    """An app password or token as a mail server takes it: printable, no spaces, 8 to 200 long."""
    v = re.sub(r'\s+', '', str(value or ''))
    return v if 8 <= len(v) <= 200 and v.isprintable() and v.isascii() else ''


def _apply_mail_change(ch, email, secret=''):
    a = ch['action']
    if a in ('recipient-add', 'recipient-remove'):
        key = LEVEL_KEYS[ch['level']]
        before = addresses(C[key])
        if a == 'recipient-add':
            after = before + [ch['email']] if ch['email'].lower() not in [x.lower() for x in before] else before
        else:
            after = [x for x in before if mail_id(x) != ch['id']]
        told = recipients('critical') + [x for x in [ch.get('email', '')] if x]
        pinned = ''
        if key == 'MAIL_TO' and not C['PANEL_ADMINS'].strip():
            # the admins were "everyone on L1": they are written down as they are now, so adding or
            # removing an L1 address changes who gets mail, never who may sign in and approve (one
            # admin could otherwise add a second address of their own, or remove the others, and
            # approve a two-admin reboot alone)
            pinned = ', '.join(sorted(panel_admins()))
            set_conf('PANEL_ADMINS', pinned)
        set_conf(key, ', '.join(after))
        mail(subject=f'Mail list changed on the dashboard by {email}', category='Approval', level='alert',
             to=list(dict.fromkeys(told + recipients('critical'))),
             body=f'{email} confirmed with a code from their mailbox: {_summary_words(ch, before)}.\n\n'
             f'{LEVEL_NAMES[ch["level"]]} is now: {", ".join(after) or "nobody"}\n\n'
             + (f'The admins (who sign in and approve) are now written down as PANEL_ADMINS={pinned}: the mail '
                'lists no longer change them.\n\n' if pinned else '')
             + 'Not expected? Undo it on the dashboard or in /etc/host-guard/guard.conf on the server.')
        return
    same = smtp_same(ch)
    if not secret and not same:                          # never the old password to a new server or account
        mail(subject='Dashboard mail change not made', category='Test', level='info', to=[email],
             body='A new mail server or account needs its own app password. Nothing was changed.')
        return
    if not same:
        # told through the settings in use now, before the switch: whoever runs the new server
        # sees every later mail (sign-in codes too), so this notice must not pass through it
        now_ = smtp_settings()
        mail(subject=f'The outgoing mail is moving to {ch["host"]}, asked by {email}', category='Test', level='alert',
             to=list(dict.fromkeys(recipients('critical') + sorted(panel_admins()))), body=
             f'{email} confirmed on the dashboard: send host-guard\'s mail as {ch["user"]} through {ch["host"]}:{ch["port"]} '
             f'(until now {now_["user"] or "?"} through {now_["host"] or "?"}:{now_["port"] or "?"}).\n\n'
             'From now on every host-guard mail, the dashboard sign-in and change codes included, goes through that '
             'server. Not expected? On the server: restore /etc/msmtprc and SMTP_PASSWORD in /etc/host-guard/.env, '
             'and end every dashboard session (sudo -u hgpanel python3 /usr/local/lib/host-guard-panel/hgpanel.py logout-all).')
    old_rc = open(C['MSMTPRC'], encoding='utf-8').read() if os.path.exists(C['MSMTPRC']) else None
    old_pw = C['SMTP_PASSWORD']
    old_from = C['MAIL_FROM']
    write_msmtprc(ch['host'], ch['port'], ch['user'])
    if secret:
        set_env('SMTP_PASSWORD', secret)
    set_conf('MAIL_FROM', ch['user'])
    ok = mail(subject=f'Mail settings changed by {email}', category='Test', level='alert', body=
              f'{email} changed the outgoing mail on the dashboard: {ch["user"]} through {ch["host"]}:{ch["port"]}.\n'
              'This mail came through the new settings, so they work.')
    st = load('mail-setup.json')
    if ok:
        st.update(password_changed=now() if secret else st.get('password_changed'), changed_by=email, last_test=now())
        save(st, 'mail-setup.json')
        return
    if old_rc is not None:                               # the new settings do not send: the old ones come back
        _write_private(C['MSMTPRC'], old_rc, 0o600)
    set_env('SMTP_PASSWORD', old_pw)
    set_conf('MAIL_FROM', old_from)
    mail(subject='Dashboard mail change undone: the new settings could not send', category='Test', level='alert', body=
         f'{email} asked for {ch["user"]} through {ch["host"]}:{ch["port"]}, but no mail went out with it, so the '
         'previous settings are back. Check the app password (Google Account, Security, App passwords) and try again.')


def _summary_words(ch, before):
    if ch['action'] == 'recipient-add':
        return f'add {ch["email"]} to {LEVEL_NAMES[ch["level"]]}'
    gone = [x for x in before if mail_id(x) == ch['id']]
    return f'remove {gone[0] if gone else "an address"} from {LEVEL_NAMES[ch["level"]]}'


def test_routes(email):
    """One mail to every address on every list, saying which levels it gets: the routing at a glance."""
    st = load('mail-setup.json')
    if now() - float(st.get('route_test_at') or 0) < 600:
        return False
    st['route_test_at'] = now()
    save(st, 'mail-setup.json')
    who = {}
    for k, v in LEVEL_KEYS.items():
        for a in addresses(C[v]):
            who.setdefault(a, []).append(LEVEL_NAMES[k])
    lines = '\n'.join(f'  {a}  {", ".join(ls)}' for a, ls in who.items())
    return mail(subject=f'Test of the mail lists (asked by {email})', category='Test', level='info', to=list(who),
                body=f'Every address host-guard mails, and what each one gets:\n\n{lines}\n\n' + '\n'.join(ACTION.values()))


def panel_admins():
    raw = C['PANEL_ADMINS'] or C['MAIL_TO']
    return {a.lower() for a in re.split(r'[,\s]+', raw.strip()) if a and EMAIL.match(a)}


def _remove_in(dfd, name, depth=0):
    """Remove the entry `name` of the directory open as `dfd`, never following a link: a
    folder is opened by its descriptor and emptied the same way (the panel creates none; this
    only clears what a taken-over panel might leave)."""
    import stat as st_
    try:
        info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not st_.S_ISDIR(info.st_mode):
            os.unlink(name, dir_fd=dfd)
            return
        if depth > 8:
            return
        sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            for n in os.listdir(sub):
                _remove_in(sub, n, depth + 1)
        finally:
            os.close(sub)
        os.rmdir(name, dir_fd=dfd)
    except OSError:
        pass


def panel_outbox():
    """Mail what the panel left in its outbox: a sign-in code (only to that address, and only
    if it is an admin) or a sign-in notice (to every admin). The panel runs unprivileged and
    cannot read the mail password; this runs as root (host-guard-panel-mail.path) and trusts
    nothing the panel controls: the outbox is opened once, without following a link, and must
    be a folder of the panel's own user; every read and removal goes through that open folder,
    so swapping the outbox for a link to another folder reaches nothing. Only small regular
    files of the panel's user are read, every entry is removed, codes are limited to 5 per
    address in 15 minutes and 30 an hour, and sign-in notices to 5 per address and 20 an hour,
    even if the panel itself were taken over."""
    import pwd
    import stat as st_
    try:
        uid = pwd.getpwnam(C['PANEL_USER']).pw_uid
    except (KeyError, ImportError):
        print(f'panel-outbox: no user {C["PANEL_USER"]}, nothing read')
        return
    try:
        dfd = os.open(C['PANEL_OUTBOX'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        print('panel-outbox: nothing to do')
        return
    try:
        info = os.fstat(dfd)
        if not st_.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            print(f'panel-outbox: {C["PANEL_OUTBOX"]} is not the 0700 folder of {C["PANEL_USER"]}, nothing read')
            return
        _panel_outbox(dfd, uid)
    finally:
        os.close(dfd)


def _panel_outbox(dfd, uid):
    import stat as st_
    names = sorted(os.listdir(dfd))
    admins = panel_admins()
    s = load('panel-mail.json')
    sent = [x for x in s.get('sent', []) if x.get('at', 0) > now() - 3600]
    told = [x for x in s.get('notices', []) if x.get('at', 0) > now() - 3600]
    changes = [x for x in s.get('changes', []) if x.get('at', 0) > now() - 3600]
    pending = {k: v for k, v in s.get('pending', {}).items() if now() - v.get('at', 0) < 600}
    done = refused = 0
    exported = False
    for n in names:
        data = None
        if OUTBOX_NAME.match(n):
            fd = None
            try:
                fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
                info = os.fstat(fd)
                if st_.S_ISREG(info.st_mode) and info.st_size <= 2048 and info.st_uid == uid and info.st_nlink == 1:
                    data = json.loads(os.read(fd, 2049).decode('utf-8'))
            except (OSError, ValueError):
                data = None
            finally:
                if fd is not None:
                    os.close(fd)
        elif n.endswith('.tmp'):
            try:
                if 0 <= now() - os.stat(n, dir_fd=dfd, follow_symlinks=False).st_mtime < 60:
                    continue                                 # being written right now
            except OSError:
                continue
        _remove_in(dfd, n)                                   # every entry goes, used or not (no endless trigger)
        if not isinstance(data, dict):
            refused += 1
            continue
        email, kind = str(data.get('email', '')).strip().lower(), data.get('kind')
        try:
            fresh = now() - float(data.get('at', 0)) < 600
        except (TypeError, ValueError):
            fresh = False
        if email not in admins or not fresh:
            refused += 1                                     # not an admin: nothing is sent, the panel cannot tell
            continue
        if kind == 'code' and re.fullmatch(r'[0-9]{6}', str(data.get('code', ''))):
            mine = [x for x in sent if x['email'] == email and x['at'] > now() - 900]
            if len(mine) >= 5 or len(sent) >= 30:
                refused += 1
                print(f'panel-outbox: code for {email} not sent (limit reached)')
                continue
            mail(subject='Your dashboard sign-in code', category='Sign-in', level='info', to=[email], body=
                 f'Code: {data["code"]}\n\nIt works once, for 10 minutes, on the host-guard dashboard of {C["SITE"]}, '
                 'in the browser that asked for it.\n\n'
                 'Did you not ask for it? Someone who can reach the dashboard (it is only reachable through a '
                 'tunnel to this server) entered your address. Nothing happens without the code. Tell the other '
                 'admins, and look at the audit log: sudo -u hgpanel python3 /usr/local/lib/host-guard-panel/hgpanel.py audit')
            sent.append({'at': now(), 'email': email})
            done += 1
        elif kind == 'signed-in':
            if len([x for x in told if x['email'] == email]) >= 5 or len(told) >= 20:
                refused += 1
                print(f'panel-outbox: sign-in notice for {email} not sent (limit reached)')
                continue
            mail(subject=f'Dashboard sign-in: {email}', category='Sign-in', level='info', body=
                 f'{email} signed in to the host-guard dashboard of {C["SITE"]} at {stamp()}.\n\n'
                 'Not expected? The session ends after 15 minutes idle or 8 hours. Look at the audit log: '
                 'sudo -u hgpanel python3 /usr/local/lib/host-guard-panel/hgpanel.py audit')
            told.append({'at': now(), 'email': email})
            done += 1
        elif kind == 'change-request':
            # a dashboard change (a source, fix, hold, reboot): root, not the panel, makes the code,
            # bound to this admin and exactly this change, and mails it with root's own words for it.
            # A taken-over panel can ask, but never confirm without the admin's mailbox.
            cid, ch = str(data.get('cid', '')), data.get('change')
            what = change_summary(ch)
            secret = ''
            if isinstance(ch, dict) and ch.get('action') == 'smtp':
                secret = secret_ok(data.get('secret'))
                if not secret and not (smtp_same(ch) and C['SMTP_PASSWORD']):
                    what = ''                              # a new server or account always needs its own password
            mine = [x for x in sent if x['email'] == email and x['at'] > now() - 900]
            if not CHANGE_ID.fullmatch(cid) or not what or cid in pending or len(pending) >= 50 \
                    or len(mine) >= 5 or len(sent) >= 30:
                refused += 1
                print(f'panel-outbox: change code for {email} not sent')
                continue
            nonce = secrets.token_hex(8)
            pending[cid] = {'email': email, 'change': ch, 'nonce': nonce, 'at': now(), 'tries': 0, 'secret': secret}
            mail(subject='Your code to confirm a dashboard change', category='Sign-in', level='info', to=[email], body=
                 f'Code: {change_code(cid, email, nonce, ch)}\n\nIt confirms this change on the host-guard dashboard of '
                 f'{C["SITE"]}, and nothing else:\n\n  {what}\n\nIt works once, for 10 minutes.\n\n'
                 'Not you? Someone is signed in as you: do not enter this code, sign out everywhere '
                 '(sudo -u hgpanel python3 /usr/local/lib/host-guard-panel/hgpanel.py logout-all) and tell the other admins.')
            sent.append({'at': now(), 'email': email})
            done += 1
        elif kind == 'confirm':
            cid, code = str(data.get('cid', '')), str(data.get('code', ''))
            p = pending.get(cid)
            if not p or p['email'] != email or not re.fullmatch(r'[0-9]{6}', code):
                refused += 1
                continue
            if not hmac.compare_digest(change_code(cid, email, p['nonce'], p['change']), code):
                p['tries'] = p.get('tries', 0) + 1
                left = 5 - p['tries']
                if left <= 0:
                    pending.pop(cid)
                mail(subject='Dashboard change not made: wrong code', category='Sign-in', level='info', to=[email],
                     body='The code did not match the change you asked for. Nothing was changed. '
                     + (f'{left} more tries for this change.' if left > 0 else 'Ask for a new code on the dashboard.'))
                refused += 1
                continue
            pending.pop(cid)
            if len(changes) >= 10:
                refused += 1
                mail(subject='Dashboard change not made', category='Advisory', level='info', to=[email],
                     body='At most 10 dashboard changes are made an hour. Try again later.')
                continue
            changes.append({'at': now(), 'email': email})
            _apply_change(p['change'], email, p.get('secret', ''))
            done += 1
            exported = True
        elif kind == 'session-replay':
            # 0.7: the panel saw a session used from another browser or address (SESSION_BIND)
            raw_ip = str(data.get('ip', ''))[:45]
            try:
                ip = str(ipaddress.ip_address(raw_ip)) if '%' not in raw_ip else ''   # a scope is free text
            except ValueError:
                ip = ''
            if len([x for x in told if x['email'] == email]) >= 5 or len(told) >= 20:
                refused += 1
                continue
            ended = data.get('enforced') is True
            mail(subject=f'Dashboard session of {email} used from another browser', category='Sign-in', level='critical',
                 body=f'The dashboard session of {email} on {C["SITE"]} was used from another browser or address '
                 f'({ip or "an unknown address"}) than the one that signed in. That is what a stolen session cookie looks like.\n\n'
                 + ('The session was ended (SESSION_BIND=enforce).' if ended else
                    'The session still works (SESSION_BIND=observe). End every session now: sudo -u hgpanel python3 '
                    '/usr/local/lib/host-guard-panel/hgpanel.py logout-all')
                 + '\n\nIf it was you (a browser update, another network), sign in again.')
            told.append({'at': now(), 'email': email})
            if envelope_on():
                envelope_module().record(this(), 'panel', 'session_replay', ip=ip,
                                         enforced=ended)
            done += 1
        elif kind == 'test-mail':
            if test_routes(email):
                done += 1
            else:
                refused += 1
        else:
            refused += 1
    if exported:
        try:
            export()                                         # the dashboard shows the new list at once
        except Exception as e:
            print(f'panel-outbox: export failed: {e}')
    s['sent'], s['notices'], s['changes'], s['pending'] = sent, told, changes, pending
    save(s, 'panel-mail.json')
    print(f'panel-outbox: {done} mailed, {refused} refused')


def test_mail():
    ok = mail('Test mail', 'If you can read this, host-guard can reach you.', category='Test')
    print('sent' if ok else 'NOT sent: check /etc/msmtprc and the MAIL_TO setting')
    sys.exit(0 if ok else 1)


# ---------------------------------------------------------------- edge-intelligence's actions (0.6.0)
INTEL_NAME = re.compile(r'[0-9a-f]{12}-[0-9a-f]{6}\.json')
INTEL_KEYS = {'id', 'action', 'reason', 'at', 'ip', 'target', 'severity'}
INTEL_TEXT = re.compile(r'[^A-Za-z0-9 .,:;()/%+=_@#\'-]')


def intel_inbox():
    """What edge-intelligence's security loop decided (its Kev agreed, or it is only an alert).
    Runs as root and trusts nothing the container wrote: the inbox is opened once without
    following a link and must be a 0700 folder of INTEL_UID; only small regular files of that
    user with the expected name are read, every entry is removed, and only three things are done:
      ban    one public address, in INTEL_JAIL, at most INTEL_BANS_PER_DAY a day;
      hold   a known advisory id (reversible: Fix now or undo);
      alert  a mail to the admins.
    Every action is mailed to the admins with how to undo it, and logged in intel.json."""
    import stat as st_
    if C['INTEL_ACTIONS'] != '1':
        return
    try:
        intel_release()
    except Exception as e:                       # a stuck hold must not stop the rest
        print(f'intel-inbox: holds not released ({e})')
    try:
        uid = int(C['INTEL_UID'])
        dfd = os.open(C['INTEL_INBOX'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (ValueError, OSError):
        return
    try:
        info = os.fstat(dfd)
        if not st_.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            print(f'intel-inbox: {C["INTEL_INBOX"]} is not the 0700 folder of uid {uid}, nothing read')
            return
        log = load('intel.json')
        day = time.strftime('%Y-%m-%d', time.gmtime())
        bans = log.setdefault('bans', {})
        for k in [k for k in bans if k != day]:
            del bans[k]
        for name in sorted(os.listdir(dfd))[:50]:
            entry = _intel_read(dfd, name, uid)
            _remove_in(dfd, name)                            # every entry goes, a folder too (never followed)
            if entry is None:
                continue
            result = _intel_do(entry, bans, day)
            what = entry.get('ip') or entry.get('target') or ''
            log.setdefault('done', []).append({'at': now(), 'id': INTEL_TEXT.sub('', str(entry.get('id', '')))[:64],
                                               'action': entry.get('action'),
                                               'what': INTEL_TEXT.sub('', str(what))[:64], 'result': result})
            log['done'] = log['done'][-300:]
        save(log, 'intel.json')
    finally:
        os.close(dfd)


def _intel_read(dfd, name, uid):
    import stat as st_
    if not INTEL_NAME.fullmatch(name):
        return None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not st_.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > 4096 or info.st_nlink != 1:
            return None
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    try:
        e = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(e, dict) or set(e) - INTEL_KEYS or e.get('action') not in ('ban', 'hold', 'alert'):
        return None
    e['reason'] = INTEL_TEXT.sub('', str(e.get('reason', '')))[:200]
    return e


def protected_address(ip, jail):
    """Why an address must not be banned by edge-intelligence, or ''. fail2ban's own banip
    does not look at ignoreip (fail2ban 1.0: addBannedIP checks nothing), so the jail's ignore
    list, this server's own addresses and the address of every open SSH session are checked here."""
    addr = ipaddress.ip_address(ip)
    rc, text = sh(f'fail2ban-client get {shlex.quote(jail)} ignoreip', 20)
    if rc != 0:
        return 'fail2ban\'s ignore list could not be read'
    for tok in re.findall(r'[0-9A-Fa-f:.]+(?:/\d{1,3})?', text):
        try:
            if addr in ipaddress.ip_network(tok, strict=False):
                return f'{ip} is on the ignore list of {jail}'
        except ValueError:
            continue
    own = set()
    for cmd in ('hostname -I', 'hostname -i'):
        rc, text = sh(cmd, 5)
        if rc == 0:
            own.update(text.split())
    if ip in own:
        return f'{ip} is this server\'s own address'
    sessions = set()
    rc, text = sh('who --ips 2>/dev/null', 5)
    if rc == 0:
        sessions.update(re.findall(r'[0-9A-Fa-f:.]{3,45}', text))
    rc, text = sh("ss -Htn state established '( sport = :22 )' 2>/dev/null", 5)
    if rc == 0:
        for row in text.splitlines():
            cols = row.split()
            if cols:
                sessions.add(cols[-1].rsplit(':', 1)[0].strip('[]'))
    for x in sessions:
        try:
            if ipaddress.ip_address(x) == addr:
                return f'{ip} has an SSH session open on this server'
        except ValueError:
            continue
    return ''


def intel_release():
    """End the holds edge-intelligence made, after INTEL_HOLD_H hours: the finding is open again
    and its automatic fix goes on as planned. A machine never holds a fix for good."""
    st = load('shield.json')
    ended = []
    for k, v in st.get('known', {}).items():
        if (v.get('status') == 'held' and str(v.get('held_by', '')).startswith('edge-intelligence')
                and v.get('held_until', 0) <= now()):
            v['status'] = 'open'
            v.pop('held_by', None)
            ended.append(f'{k}: {v.get("name", "")} ({v.get("vuln", "")})')
    if ended:
        save(st, 'shield.json')
        mail(subject=f'edge-intelligence\'s hold ended on {len(ended)} finding(s)', category='Approval', level='info',
             body='These are open again; their automatic fixes go on as planned:\n' + '\n'.join('  ' + x for x in ended))


def _intel_do(e, bans, day):
    why = e['reason'] or 'no reason given'
    if e['action'] == 'ban':
        ip = ban_address(e.get('ip', ''))
        jail = C['INTEL_JAIL']
        if not ip:
            return 'refused: not one public address'
        if jail not in C['JAILS'].split():
            return f'refused: the jail {jail} is not one of host-guard\'s'
        if bans.get(day, 0) >= int(C['INTEL_BANS_PER_DAY'] or 20):
            return 'refused: the daily limit of bans from edge-intelligence is reached'
        keep = protected_address(ip, jail)
        if keep:
            return f'refused: {keep}'
        rc, out = sh(f'fail2ban-client set {shlex.quote(jail)} banip {shlex.quote(ip)}', 20)
        if rc != 0:
            return f'fail2ban refused: {out.strip()[:120]}'
        bans[day] = bans.get(day, 0) + 1
        # its own category: its bans never use up the hourly mails of host-guard's own ban notices
        mail(subject=f'edge-intelligence banned {ip} ({jail})', category='Advice', level='alert',
             body=f'edge-intelligence\'s security loop decided it (its Kev agreed): {why}\n\n'
             f'Undo on the server: sudo fail2ban-client set {jail} unbanip {ip}\n'
             'Its reasons and evidence: EdgeShell, Insights, edge-intelligence, Security.')
        return 'banned'
    if e['action'] == 'hold':
        target = str(e.get('target', ''))
        if not re.fullmatch(r'[0-9a-f]{8}', target):
            return 'refused: not an advisory id'
        if (load('shield.json').get('known', {}).get(target) or {}).get('intel_held'):
            return 'refused: edge-intelligence held this finding before; only an admin can hold it again'
        ok, msg = approvals_module().approve(this(), 'hold', target, 'edge-intelligence', 'console')
        if ok:
            st = load('shield.json')
            v = st.get('known', {}).get(target)
            hours = float(C['INTEL_HOLD_H'] or 24)
            if v is not None and v.get('status') == 'held':
                v.update(intel_held=True, held_until=now() + hours * 3600)
                save(st, 'shield.json')
            why += f'\nThe hold ends by itself in {hours:g} hours, and edge-intelligence cannot hold this finding again.'
            mail(subject=f'edge-intelligence held the fix {target}', category='Approval', level='alert',
                 body=f'edge-intelligence\'s security loop held this fix until its sources can be read: {why}\n'
                 f'Result: {msg}\n\nUndo: approve it again on the dashboard (Fix now), or: sudo hostguard approvals')
        return ('held: ' if ok else 'not held: ') + msg[:120]
    sev = {'critical': 'alert', 'high': 'alert'}.get(str(e.get('severity', '')), 'info')
    mail(subject=f'edge-intelligence: {why[:120]}', category='Advice', level=sev,
         body=f'edge-intelligence\'s security loop raised this: {why}\n\n'
         'It changes nothing on the server. Its reasons and evidence: EdgeShell, Insights, edge-intelligence, Security.')
    return 'mailed'


COMMANDS = {'health': health, 'cost': cost, 'watch': watch, 'feeds': feeds, 'scan': scan, 'backup': backup,
            'restore-test': restore_test, 'patch-window': patch_window, 'boot': boot, 'report': report,
            'status': status, 'test-mail': test_mail, 'unlock': unlock, 'export': export, 'whereami': whereami,
            'panel-outbox': lambda: panel_outbox(), 'intel-inbox': lambda: intel_inbox(),
            'shield': lambda: shield_module().run(this()),
            'replies': lambda: sys.exit(approvals_module().poll(this())),
            'approvals': lambda: print('\n'.join(approvals_module().lines(this())))}
SHIELD_CLI = ('inventory', 'findings', 'hold', 'ignore', 'fix', 'undo', 'sources', 'bulletins')
ENVELOPE_CLI = ('envelope', 'ledger', 'events', 'events-collect', 'egress', 'edr', 'rules', 'split', 'fetch-child', 'nodes')


def _on(value):
    return str(value).strip().lower() in ('1', 'on', 'yes', 'true')


def envelope_on():
    """Is any part of the 0.7 envelope switched on? (Everything is off after an upgrade.)"""
    return any(_on(C[k]) for k in ('EVENTS', 'LEDGER', 'RULES', 'EDR', 'PRIV_SPLIT', 'NODE_GUARD')) or \
        str(C['EGRESS']).strip().lower() in ('observe', 'enforce')


def this():
    """This module, as shield.py gets it (also when loaded by a test, not imported)."""
    import types
    return sys.modules.get(__name__) or types.SimpleNamespace(**globals())


def shield_module():
    """guard/shield.py, installed next to this file's libraries (loaded only when used)."""
    return _lib('shield')


def approvals_module():
    """guard/approvals.py: approvals by reply, on the dashboard and on the console."""
    return _lib('approvals')


_ENVELOPE = []


_NODES = []


def nodes_module():
    """guard/nodes.py: the hub side of the node guard (0.8)."""
    if not _NODES:
        _NODES.append(_lib('nodes'))
    return _NODES[0]


_PRICING = []


def pricing_module():
    """guard/pricing.py: the cost report's prices off AWS (0.7.1), loaded once per run."""
    if not _PRICING:
        _PRICING.append(_lib('pricing'))
    return _PRICING[0]


def envelope_module():
    """guard/envelope.py: the 0.7 security envelope (loaded once per run, only when used)."""
    if not _ENVELOPE:
        _ENVELOPE.append(_lib('envelope'))
    return _ENVELOPE[0]


def _lib(name):
    import importlib.util
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), f'{name}.py')
    path_ = here if os.path.exists(here) else os.path.join(os.path.dirname(C['SHIELD_PATH']), f'{name}.py')
    spec = importlib.util.spec_from_file_location(f'hostguard_{name}', path_)
    mod = importlib.util.module_from_spec(spec)
    # compiled once, kept in a root-only cache outside the installed files (rollback and purge stay
    # exact); not root (tests) or no folder: compiled each time, as before
    cache = C['PYCACHE']
    try:
        if os.geteuid() == 0:
            os.makedirs(cache, mode=0o700, exist_ok=True)
        sys.pycache_prefix = cache if os.access(cache, os.W_OK) else None
        sys.dont_write_bytecode = sys.pycache_prefix is None
    except (OSError, AttributeError):
        sys.dont_write_bytecode = True
    spec.loader.exec_module(mod)
    return mod


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] in COMMANDS or sys.argv[1:] == ['whereami', '--short']:
        COMMANDS[sys.argv[1]]()
    elif len(sys.argv) >= 2 and sys.argv[1] in SHIELD_CLI:
        sys.exit(shield_module().cli(this(), sys.argv[1:]))
    elif len(sys.argv) == 4 and sys.argv[1] == 'notice' and sys.argv[2] in ('ok', 'failed'):
        # an update result from the version manager (host-guard update), body on stdin
        mail(sys.argv[3][:160], sys.stdin.read(64 * 1024) or sys.argv[3],
             level='alert' if sys.argv[2] == 'failed' else 'info', category='Updates')
    elif len(sys.argv) >= 2 and sys.argv[1] == 'setup':
        sys.exit(pricing_module().setup(this(), sys.argv[2:]))
    elif len(sys.argv) >= 2 and sys.argv[1] in ENVELOPE_CLI:
        sys.exit(envelope_module().cli(this(), sys.argv[1:]))
    else:
        print(__doc__)
        sys.exit(2)
