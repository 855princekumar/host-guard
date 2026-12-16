#!/usr/bin/env python3
"""host-guard panel: one page for the admins, read-only in this version.
Python 3 standard library and one SQLite file, nothing else.

    hgpanel serve                       run the panel (systemd runs it as the user hgpanel)
The dashboard (/) is one page drawn with Apache ECharts (static/, served from this server, never a
CDN): bans and their history, intrusion events, findings, cloud and provider bulletins, sources,
mails. /classic is the same status without any script.
    hgpanel audit [N]                   the last N audit lines (code requests, sign-ins, failures)
    hgpanel logout-all                  end every session (everyone signs in again with a new code)

Sign-in: no password. An admin enters their email address; a 6-digit code goes to that
address, and only that address. It works once, for 10 minutes. The admins are the
addresses host-guard mails (MAIL_TO in /etc/host-guard/guard.conf, set at install with
--mail-to), or PANEL_ADMINS there when set.

Security model
  * Listens on 127.0.0.1 only (reach it through an SSH tunnel or Tailscale): only someone
    who can open the tunnel sees the sign-in page at all. Another address needs
    ALLOW_REMOTE=1 and a matching ALLOWED_HOSTS entry.
  * Runs as an unprivileged user that cannot read host-guard's state, .env or the mail
    password. It writes a code request into its outbox; a root service (`hostguard
    panel-outbox`, started by host-guard-panel-mail.path) checks the address against the
    admin list, limits how often it mails, and sends it. The panel never learns who the
    admins are, so its answer is the same for every address.
  * Codes: random, only a salted SHA-256 is stored; single use; 10 minutes; 5 wrong tries
    burn the code; 3 requests per address in 10 minutes. 10 failures in 15 minutes block
    further guesses (a right code still gets in).
  * Every sign-in is mailed to all admins (a session someone else opened is noticed).
  * Sessions: random 256-bit token, only its SHA-256 is stored; HttpOnly, SameSite=Strict,
    Secure; 15 minutes idle, 8 hours at most; a new token at every sign-in.
  * Every form carries a CSRF token; posts from another origin are refused; every query is
    parameterized; every value shown is HTML-escaped; strict Content-Security-Policy with no
    script on the sign-in, confirm and classic pages; the dashboard runs only its own two files
    (script-src 'self', no inline script, no eval, Subresource Integrity), builds every value
    with textContent, and polls a JSON status that needs the session; Host header checked.
  * Behind a reverse proxy on the same machine (Caddy, nginx): TRUST_PROXY=1 takes the client
    address from the last X-Forwarded-For entry, only when the peer is loopback.

Settings: /etc/host-guard-panel/panel.conf (KEY=VALUE), environment HGP_<KEY> wins.
"""
import hashlib
import hmac
import html
import http.server
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse

CONF = os.environ.get('HGP_CONF', '/etc/host-guard-panel/panel.conf')
DEFAULTS = {
    'BIND': '127.0.0.1', 'PORT': '8650', 'ALLOW_REMOTE': '0', 'ALLOWED_HOSTS': '',
    'DB': '/var/lib/host-guard-panel/panel.db', 'STATUS_FILE': '/var/lib/host-guard-export/status.json',
    'OUTBOX': '/var/lib/host-guard-panel/outbox',
    'COOKIE_SECURE': '1', 'IDLE_MIN': '15', 'MAX_HOURS': '8',
    'CODE_MIN': '10', 'CODE_TRIES': '5', 'CODE_REQUESTS': '3', 'CODE_REQUESTS_ALL': '10', 'LOCK_MIN': '15', 'IP_LIMIT': '10',
    'TRUST_PROXY': '0',
}
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
STATIC_FILES = {'app.js': 'text/javascript; charset=utf-8', 'app.css': 'text/css; charset=utf-8',
                'echarts.min.js': 'text/javascript; charset=utf-8'}
STATIC_PATHS = {n: os.path.join(STATIC, n) for n in STATIC_FILES}   # every file served, fixed at start
JAIL = re.compile(r'[A-Za-z0-9_.-]{1,40}')
MAIL_LEVELS = {'l1': 'L1 (every mail)', 'l2': 'L2 (P2 Attention and P1 Critical)', 'l3': 'L3 (P1 Critical only)',
               'report': 'the daily report'}
SMTP_HOST = re.compile(r'[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,24}')
MAX_BODY = 8192
EMAIL = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$')


def read_kv(file):
    out = {}
    try:
        for line in open(file, encoding='utf-8'):
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except (FileNotFoundError, PermissionError):
        pass
    return out


def conf():
    c = dict(DEFAULTS)
    c.update({k: v for k, v in read_kv(CONF).items() if k in DEFAULTS})
    for k in DEFAULTS:
        if os.environ.get('HGP_' + k):
            c[k] = os.environ['HGP_' + k]
    return c


C = conf()


# ---------------------------------------------------------------- database
SCHEMA = '''
CREATE TABLE IF NOT EXISTS codes (
  email TEXT NOT NULL, owner TEXT NOT NULL, salt TEXT NOT NULL, code_hash TEXT NOT NULL, created REAL NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (email, owner));
CREATE TABLE IF NOT EXISTS requests (email TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, created REAL NOT NULL, seen REAL NOT NULL, ip TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS failures (ip TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS changes (sess TEXT PRIMARY KEY, data TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit (at REAL NOT NULL, ip TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS failures_ip ON failures (ip, at);
CREATE INDEX IF NOT EXISTS requests_email ON requests (email, at);
'''
_lock = threading.Lock()
CODE_RE = re.compile(r'[0-9]{6}')                               # ASCII digits only (str.isdigit takes any script)
AUDIT_ROWS = 100_000


_READY = {}


def db():
    path = C['DB']
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    con = sqlite3.connect(path, timeout=10, isolation_level=None)
    con.execute('PRAGMA synchronous=NORMAL')                    # safe with WAL; one fsync per checkpoint
    if _READY.get('db') == path and os.path.exists(path):
        return con                                              # the schema is checked once per process
    con.execute('PRAGMA journal_mode=WAL')
    for table in ('codes', 'requests'):                         # 0.4.0 drafts: codes were not bound to a browser
        have = [r[1] for r in con.execute(f'PRAGMA table_info({table})')]
        if have and 'owner' not in have:
            con.execute(f'DROP TABLE {table}')
    con.executescript(SCHEMA)
    cols = [r[1] for r in con.execute('PRAGMA table_info(sessions)')]
    if 'email' not in cols:                                     # a panel database from before 0.4
        con.execute("ALTER TABLE sessions ADD COLUMN email TEXT NOT NULL DEFAULT ''")
    con.execute('DROP TABLE IF EXISTS admin')                   # the password and authenticator of 0.3
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _READY['db'] = path
    return con


def audit(con, ip, event, detail=''):
    con.execute('INSERT INTO audit (at, ip, event, detail) VALUES (?, ?, ?, ?)', (time.time(), ip, event, detail[:200]))
    con.execute('DELETE FROM audit WHERE at < ?', (time.time() - 180 * 86400,))      # 180 days kept
    con.execute('DELETE FROM audit WHERE rowid <= (SELECT MAX(rowid) FROM audit) - ?', (AUDIT_ROWS,))  # and at most this many


# ---------------------------------------------------------------- the outbox (read by the root mailer)
def outbox(kind, email, **extra):
    """Leave a request for `hostguard panel-outbox` (root): kind 'code' (mail this code to
    this address, if it is an admin) or 'signed-in' (tell every admin). One small JSON file,
    created new (never through a link), readable only by this user and root."""
    os.makedirs(C['OUTBOX'], mode=0o700, exist_ok=True)
    name = os.path.join(C['OUTBOX'], f'{int(time.time() * 1000)}-{secrets.token_hex(8)}.json')
    data = json.dumps({'kind': kind, 'email': email, 'at': time.time(), **extra}).encode()
    fd = os.open(name + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.replace(name + '.tmp', name)                            # the mailer sees only whole files


# ---------------------------------------------------------------- codes
def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def norm(email):
    e = (email or '').strip().lower()
    return e if EMAIL.match(e) else ''


def request_code(con, ip, email, owner, purpose='sign-in', summary=''):
    """Make a code for this address and hand it to the mailer. Returns the message shown,
    the same for every address (the panel does not know who the admins are).

    The code belongs to the browser that asked (`owner`, the hash of its hg_ask cookie): only
    that browser can use it, so another visitor can neither replace an admin's code nor burn it
    with wrong tries. Limits: CODE_REQUESTS per browser and address, CODE_REQUESTS_ALL per
    address in 10 minutes (the root mailer adds 5 per address in 15 minutes)."""
    msg = 'If this address belongs to an admin of this server, a code is on its way. It works once, for 10 minutes.'
    e = norm(email)
    if not e:
        return False, 'Enter an email address.'
    with _lock:
        t = time.time()
        con.execute('DELETE FROM requests WHERE at < ?', (t - 600,))
        con.execute('DELETE FROM codes WHERE created < ?', (t - float(C['CODE_MIN']) * 60,))
        mine = con.execute('SELECT COUNT(*) FROM requests WHERE email = ? AND owner = ?', (e, owner)).fetchone()[0]
        every = con.execute('SELECT COUNT(*) FROM requests WHERE email = ?', (e,)).fetchone()[0]
        if mine >= int(C['CODE_REQUESTS']) or every >= int(C['CODE_REQUESTS_ALL']):
            audit(con, ip, 'code throttled', e)
            return True, msg                                     # same answer; no new code
        code = str(secrets.randbelow(10 ** 6)).zfill(6)
        salt = secrets.token_hex(16)
        con.execute('INSERT OR REPLACE INTO codes (email, owner, salt, code_hash, created, tries) VALUES (?, ?, ?, ?, ?, 0)',
                    (e, owner, salt, sha(salt + code), t))
        con.execute('INSERT INTO requests (email, owner, at) VALUES (?, ?, ?)', (e, owner, t))
        audit(con, ip, 'code requested' if purpose == 'sign-in' else 'change code requested', e)
    outbox('code', e, code=code, ip=ip, purpose=purpose, summary=summary[:300])
    return True, msg


def ip_blocked(con, ip):
    since = time.time() - float(C['LOCK_MIN']) * 60
    con.execute('DELETE FROM failures WHERE at < ?', (since,))
    n = con.execute('SELECT COUNT(*) FROM failures WHERE ip = ? AND at >= ?', (ip, since)).fetchone()[0]
    return n >= int(C['IP_LIMIT'])


def check_code(con, ip, e, code, owner):
    """(True, '') when `code` is the live code of (e, owner), which it uses up; else (False,
    message) and the try counts against the code. Call with _lock held."""
    code = (code or '').strip()
    blocked = ip_blocked(con, ip)
    row = con.execute('SELECT salt, code_hash, created, tries FROM codes WHERE email = ? AND owner = ?',
                      (e, owner)).fetchone() if e and owner else None
    fresh = bool(row) and time.time() - row[2] <= float(C['CODE_MIN']) * 60 and row[3] < int(C['CODE_TRIES'])
    good = fresh and CODE_RE.fullmatch(code) is not None and hmac.compare_digest(sha(row[0] + code), row[1])
    if not good:
        # every wrong try counts against the code, blocked or not: CODE_TRIES and it is gone
        con.execute('INSERT INTO failures (ip, at) VALUES (?, ?)', (ip, time.time()))
        if row:
            if fresh and row[3] + 1 < int(C['CODE_TRIES']):
                con.execute('UPDATE codes SET tries = tries + 1 WHERE email = ? AND owner = ?', (e, owner))
            else:
                con.execute('DELETE FROM codes WHERE email = ? AND owner = ?', (e, owner))     # burned
                audit(con, ip, 'code burned', e)
        if blocked:
            # Every visitor arrives as 127.0.0.1 through the tunnel, so this counter is shared:
            # it slows guessing, but the right code always gets in.
            audit(con, ip, 'blocked', 'too many failures from this address')
            return False, 'Too many failed sign-ins. Try again later.'
        audit(con, ip, 'code failed', e or '(no address)')
        return False, 'That code is not valid. Ask for a new one.'
    con.execute('DELETE FROM codes WHERE email = ? AND owner = ?', (e, owner))       # single use
    return True, ''


def sign_in(con, ip, email, code, owner):
    """Returns (session token or None, message). The code is single use: it is deleted on
    success, and burned after CODE_TRIES wrong tries or CODE_MIN minutes. Only the browser
    that asked for it (`owner`) can use it."""
    e = norm(email)
    with _lock:
        ok, msg = check_code(con, ip, e, code, owner)
        if not ok:
            return None, msg
        audit(con, ip, 'sign-in', e)
        token = new_session(con, ip, e)
    outbox('signed-in', e, ip=ip)
    return token, ''


# ---------------------------------------------------------------- changes (advisory sources)
SOURCE_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
FINDING_ID = re.compile(r'[0-9a-f]{8}')
VERBS = {'fix': 'fix now', 'hold': 'hold the automatic fix of', 'reboot': 'approve a reboot of the server now'}


def describe(ch):
    if ch['action'] == 'approve':
        if ch['verb'] == 'reboot':
            return VERBS['reboot']
        return f'{VERBS[ch["verb"]]} finding {ch["target"]}' + (f' ({ch["what"]})' if ch.get('what') else '')
    if ch['action'] == 'add':
        return f'add the {"web page" if ch["fmt"] == "page" else "feed"} "{ch["name"]}" at {ch["url"]} as an advisory source'
    if ch['action'] == 'recipient-add':
        return f'add {ch["email"]} to the mail list {MAIL_LEVELS[ch["level"]]}'
    if ch['action'] == 'recipient-remove':
        return f'remove an address ({ch["id"]}) from the mail list {MAIL_LEVELS[ch["level"]]}'
    if ch['action'] == 'smtp':
        return (f'send the mail as {ch["user"]} through {ch["host"]}:{ch["port"]}'
                + (' with the new app password you typed' if ch.get('new_secret') else ''))
    if ch['action'] == 'ban':
        return f'ban {ch["ip"]} in the fail2ban jail {ch["jail"]}'
    if ch['action'] == 'unban':
        return f'unban {ch["ip"]} from the fail2ban jail {ch["jail"]}'
    return f'remove the advisory source {ch["id"]}'


def ban_address(value):
    """One address on the internet, as fail2ban takes it, or '' (private, local and reserved
    addresses are never banned or unbanned from the dashboard; root checks again)."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return ''
    return str(ip) if ip.is_global else ''


def start_change(con, ip, sess, form):
    """Check the form, keep the change for this session and mail its admin a code that names
    the change. Returns (change or None, message)."""
    action = form.get('action', '')
    if action == 'add':
        ch = {'action': 'add', 'name': re.sub(r'[\x00-\x1f\x7f]', '', form.get('name', '')).strip()[:80],
              'url': form.get('url', '').strip(), 'fmt': form.get('fmt', 'feed')}
        if not ch['name']:
            return None, 'Give the source a name.'
        if not ch['url'].startswith('https://') or len(ch['url']) > 400 or re.search(r'[\s<>"\x00-\x1f]', ch['url']):
            return None, 'The address must start with https:// (at most 400 characters, no spaces).'
        if ch['fmt'] not in ('feed', 'page'):
            return None, 'The format is feed or page.'
    elif action == 'remove' and SOURCE_ID.fullmatch(form.get('id', '')):
        ch = {'action': 'remove', 'id': form['id']}
    elif action == 'approve' and form.get('verb') in ('fix', 'hold') and FINDING_ID.fullmatch(form.get('target', '')):
        ch = {'action': 'approve', 'verb': form['verb'], 'target': form['target'],
              'what': re.sub(r'[\x00-\x1f\x7f]', '', form.get('what', ''))[:120]}
    elif action == 'approve' and form.get('verb') == 'reboot' and form.get('target') == 'now':
        ch = {'action': 'approve', 'verb': 'reboot', 'target': 'now'}
    elif action == 'recipient-add':
        if form.get('level') not in MAIL_LEVELS or not EMAIL.match(form.get('email', '').strip()):
            return None, 'Pick a list and give one email address.'
        ch = {'action': action, 'level': form['level'], 'email': form['email'].strip()}
    elif action == 'recipient-remove':
        if form.get('level') not in MAIL_LEVELS or not re.fullmatch(r'[0-9a-f]{12}', form.get('id', '')):
            return None, 'Unknown address.'
        ch = {'action': action, 'level': form['level'], 'id': form['id']}
    elif action == 'smtp':
        host, port, user = form.get('host', '').strip(), form.get('port', '').strip(), form.get('user', '').strip()
        if not SMTP_HOST.fullmatch(host) or port not in ('25', '465', '587', '2525') or not EMAIL.match(user):
            return None, 'Give the mail server (smtp.gmail.com), its port (587) and the account address.'
        secret = re.sub(r'\s+', '', form.get('secret', ''))
        if secret and not (8 <= len(secret) <= 200 and secret.isprintable() and secret.isascii()):
            return None, 'The app password is 8 to 200 letters (a Gmail app password has 16).'
        ch = {'action': action, 'host': host, 'port': port, 'user': user, 'new_secret': bool(secret)}
    elif action in ('ban', 'unban'):
        if not JAIL.fullmatch(form.get('jail', '')):
            return None, 'Pick a jail.'
        ip = ban_address(form.get('ip', ''))
        if not ip:
            return None, 'Give one address on the internet (not a private, local or reserved one).'
        ch = {'action': action, 'jail': form['jail'], 'ip': ip}
    else:
        return None, 'Unknown change.'
    with _lock:
        t = time.time()
        con.execute('DELETE FROM changes WHERE created < ?', (t - float(C['CODE_MIN']) * 60,))
        asked = con.execute("SELECT COUNT(*) FROM audit WHERE event = 'change code requested' AND detail = ? AND at > ?",
                            (sess['email'], t - 600)).fetchone()[0]
        if asked >= 5:
            audit(con, ip, 'change throttled', sess['email'])
            return None, 'Too many changes asked for in 10 minutes. Try again later.'
        cid = secrets.token_hex(16)
        con.execute('INSERT OR REPLACE INTO changes (sess, data, created) VALUES (?, ?, ?)',
                    (sess['hash'], json.dumps(dict(ch, cid=cid, tries=0)), t))
        audit(con, ip, 'change code requested', sess['email'])
    # the app password goes once, straight to root's outbox: never into this panel's database
    extra = {'secret': re.sub(r'\s+', '', form.get('secret', ''))} if ch['action'] == 'smtp' and ch.get('new_secret') else {}
    outbox('change-request', sess['email'], cid=cid, change={k: v for k, v in ch.items() if k not in ('what', 'new_secret')},
           **extra)
    return ch, (f'The server is mailing a code for this change to {sess["email"]}. It names the change in the '
                'server\'s own words and works once, for 10 minutes.')


def confirm_change(con, ip, sess, code):
    """Pass the admin's code for the waiting change to root, which alone can check it (the
    panel never sees it). Returns (True, message) once handed on, else (False, message)."""
    code = (code or '').strip()
    with _lock:
        row = con.execute('SELECT data, created FROM changes WHERE sess = ?', (sess['hash'],)).fetchone()
        if not row or time.time() - row[1] > float(C['CODE_MIN']) * 60:
            return False, 'No change is waiting for a code. Start again.'
        ch = json.loads(row[0])
        if not CODE_RE.fullmatch(code):
            return False, 'Enter the 6-digit code from the mail.'
        ch['tries'] = ch.get('tries', 0) + 1
        if ch['tries'] >= 5:
            con.execute('DELETE FROM changes WHERE sess = ?', (sess['hash'],))
        else:
            con.execute('UPDATE changes SET data = ? WHERE sess = ?', (json.dumps(ch), sess['hash']))
        audit(con, ip, 'change code entered', f'{sess["email"]}: {describe(ch)}')
    outbox('confirm', sess['email'], cid=ch['cid'], code=code)
    return True, ('Sent to the server with your code. If it matches, the server makes the change and mails every '
                  'admin (a reboot needs another admin too); if not, you get a mail and can enter it again. '
                  'This page follows within a minute.')


# ---------------------------------------------------------------- sessions
def new_session(con, ip, email):
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    t = time.time()
    con.execute('INSERT INTO sessions (token_hash, csrf, created, seen, ip, email) VALUES (?, ?, ?, ?, ?, ?)',
                (sha(token), csrf, t, t, ip, email))
    return token


def get_session(con, token, touch=True):
    if not token or len(token) > 100:
        return None
    row = con.execute('SELECT token_hash, csrf, created, seen, email FROM sessions WHERE token_hash = ?',
                      (sha(token),)).fetchone()
    if not row or not row[4]:
        return None
    t = time.time()
    if t - row[3] > float(C['IDLE_MIN']) * 60 or t - row[2] > float(C['MAX_HOURS']) * 3600:
        con.execute('DELETE FROM sessions WHERE token_hash = ?', (row[0],))
        return None
    if touch:
        con.execute('UPDATE sessions SET seen = ? WHERE token_hash = ?', (t, row[0]))
    return {'hash': row[0], 'csrf': row[1], 'email': row[4]}


# ---------------------------------------------------------------- pages
CSS = b'''*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;background:#f6f7f9;color:#1c2330}
@media (prefers-color-scheme:dark){body{background:#12161d;color:#e3e7ee}.card{background:#1b212b!important;border-color:#2a3240!important}
th{color:#9aa6b8!important}input{background:#12161d;color:#e3e7ee;border-color:#2a3240}}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 16px;border-bottom:1px solid #8883}
main{max-width:1100px;margin:0 auto;padding:16px}h1{font-size:18px;margin:0}h2{font-size:15px;margin:0 0 8px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fill,minmax(320px,1fr))}
.card{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:12px;overflow:auto}
table{border-collapse:collapse;width:100%}td,th{padding:3px 6px;text-align:left;vertical-align:top;border-bottom:1px solid #8882}
th{color:#5b6576;font-weight:500;white-space:nowrap}.bad{color:#c62828;font-weight:600}.ok{color:#2e7d32;font-weight:600}
form.login{max-width:360px;margin:10vh auto}label{display:block;margin:10px 0 4px}
input{width:100%;padding:8px;border:1px solid #c5cbd5;border-radius:6px;font:inherit}
button{margin-top:14px;padding:8px 14px;border:0;border-radius:6px;background:#2f5bd3;color:#fff;font:inherit;cursor:pointer}
.err{color:#c62828}.note{color:#067647}.muted{color:#8a94a6;font-size:13px}pre{white-space:pre-wrap;margin:0;font-size:13px}
.who{margin-left:auto;font-size:13px;color:#8a94a6}
form.inline{display:inline-block;margin-right:6px}form.inline button{margin-top:4px;padding:4px 10px}
'''
SECTIONS = [('health', 'Health'), ('watch', 'Intrusion watch'), ('bans', 'Bans'), ('backup', 'Backup'),
            ('restore_test', 'Restore test'), ('scan', 'Scan'), ('feeds', 'Early warning'), ('lockdown', 'Lockdown')]


def esc(v):
    return html.escape(str(v), quote=True)


def when(t):
    try:
        return time.strftime('%Y-%m-%d %H:%M', time.localtime(float(t)))
    except (TypeError, ValueError):
        return esc(t)


def render_value(v, depth=0):
    if isinstance(v, dict):
        if not v:
            return '<span class="muted">none</span>'
        rows = ''.join(f'<tr><th>{esc(k)}</th><td>{when(x) if k in ("at", "last", "since") else render_value(x, depth + 1)}'
                       f'</td></tr>' for k, x in list(v.items())[:50])
        return f'<table>{rows}</table>'
    if isinstance(v, list):
        if not v:
            return '<span class="muted">none</span>'
        if depth > 1:
            return f'<pre>{esc(json.dumps(v, indent=1)[:2000])}</pre>'
        return ''.join(f'<div>{render_value(x, depth + 1)}</div>' for x in v[:30])
    if v is None:
        return '<span class="muted">not run yet</span>'
    return esc(v)


def page(title, body, csrf=None, who=''):
    out = (f'<span class="who">{esc(who)}</span><form method="post" action="/logout"><input type="hidden" name="csrf" '
           f'value="{esc(csrf)}"><button>Sign out</button></form>') if csrf else ''
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{esc(title)}</title>'
            f'<link rel="stylesheet" href="/style.css"></head><body><header><h1>{esc(title)}</h1>{out}</header>'
            f'<main>{body}</main></body></html>').encode()


def dashboard(sess):
    csrf, who = sess['csrf'], sess['email']
    try:
        with open(C['STATUS_FILE'], encoding='utf-8') as f:
            s = json.load(f)
    except (FileNotFoundError, PermissionError, ValueError) as e:
        return page('host-guard', f'<p class="err">No status yet ({esc(type(e).__name__)}). Is the '
                                  f'host-guard-export timer running?</p>', csrf, who)
    age = time.time() - float(s.get('generated') or 0)
    stale = f' <span class="bad">({int(age // 60)} min old)</span>' if age > 600 else ''
    problems = s.get('open_problems') or []
    head = (f'<p>{esc(s.get("site", ""))}: status of {when(s.get("generated"))}{stale}. '
            + (f'<span class="bad">{len(problems)} open problem(s)</span>' if problems else '<span class="ok">No open problems</span>')
            + '</p>')
    cards = ['<div class="card"><h2>Open problems</h2>' + (
        '<table>' + ''.join(f'<tr><td>{when(p.get("at"))}</td><td>{esc(p.get("subject") or p.get("key"))}</td></tr>'
                            for p in problems) + '</table>' if problems else '<span class="muted">none</span>') + '</div>']
    cards += [f'<div class="card"><h2>{esc(label)}</h2>{render_value(s.get(key))}</div>' for key, label in SECTIONS]
    mails = list(reversed(s.get('mails') or []))[:15]
    cards.append('<div class="card"><h2>Recent mails</h2><table>' + ''.join(
        f'<tr><td>{when(m.get("at"))}</td><td>{esc(m.get("subject", ""))}</td></tr>' for m in mails) + '</table></div>')
    return page('host-guard', head + '<div class="grid">' + ''.join(cards) + '</div>'
                + '<p class="muted"><a href="/advisories">Advisories and approvals</a> . '
                  '<a href="/sources">Advisory sources</a> . <a href="/audit">Audit log</a>. '
                  'Everything else is changed on the server.</p>', csrf, who)


def bans_page(sess, msg='', err=''):
    """fail2ban's jails and the addresses banned now, with Unban, and a form to ban one; works
    without script (the dashboard links here after a change)."""
    jails = (status().get('gui') or {}).get('jails') or {}
    csrf = esc(sess['csrf'])

    def form(action, jail, ip, label):
        return (f'<form method="post" action="/change" class="inline"><input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="action" value="{action}"><input type="hidden" name="jail" value="{esc(jail)}">'
                f'<input type="hidden" name="ip" value="{esc(ip)}"><button>{esc(label)}</button></form>')
    rows = ''.join(f'<tr><td>{esc(j)}</td><td>{esc(ip)}</td><td>{form("unban", j, ip, "Unban")}</td></tr>'
                   for j, v in sorted(jails.items()) for ip in (v.get('ips') or [])[:300])
    opts = ''.join(f'<option value="{esc(j)}">{esc(j)}</option>' for j in sorted(jails))
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    body = (f'{note}{bad}<div class="card"><h2>Banned now</h2><table><tr><th>Jail</th>'  # nosec B608 (HTML)
            '<th>Address</th><th></th></tr>'
            f'{rows or "<tr><td colspan=3>Nobody is banned.</td></tr>"}</table></div>'
            '<div class="card"><h2>Ban an address</h2><form method="post" action="/change">'
            f'<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="action" value="ban">'
            f'<label for="j">Jail</label><select id="j" name="jail">{opts}</select>'
            '<label for="i">Address</label><input id="i" name="ip" required maxlength="45" placeholder="203.0.113.7">'
            '<button>Ban: mail me a code to confirm</button></form><p class="muted">Every ban and unban needs a fresh '
            'code from your mailbox and is mailed to every admin. Private and local addresses are refused.</p></div>'
            '<p><a href="/">Back</a></p>')
    return page('host-guard bans', body, sess['csrf'], sess['email'])


def mail_page(sess, msg='', err=''):
    """Who is mailed at which severity, the outgoing account, and the forms to change them; the
    addresses come masked from root (the panel never holds the whole list)."""
    m = status().get('mail_setup') or {}
    csrf = esc(sess['csrf'])
    rows = ''
    for lvl, name in MAIL_LEVELS.items():
        people = (m.get('levels') or {}).get(lvl) or []
        rows += (f'<tr><td>{esc(name)}</td><td>' + (''.join(
            f'<div>{esc(p.get("masked"))} <form method="post" action="/change" class="inline"><input type="hidden" '
            f'name="csrf" value="{csrf}"><input type="hidden" name="action" value="recipient-remove"><input type="hidden" '
            f'name="level" value="{lvl}"><input type="hidden" name="id" value="{esc(p.get("id"))}"><button>Remove</button>'
            '</form></div>' for p in people) or '<span class="muted">nobody</span>') + '</td></tr>')
    opts = ''.join(f'<option value="{k}">{esc(v)}</option>' for k, v in MAIL_LEVELS.items())
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    body = (f'{note}{bad}<div class="card"><h2>Who gets what</h2><table>{rows}</table>'  # nosec B608 (HTML)
            '<form method="post" action="/change"><input type="hidden" name="csrf" value="' + csrf + '">'
            '<input type="hidden" name="action" value="recipient-add"><label for="l">List</label>'
            f'<select id="l" name="level">{opts}</select><label for="e">Address</label>'
            '<input id="e" name="email" type="email" required maxlength="254"><button>Add</button></form></div>'
            '<div class="card"><h2>Outgoing mail</h2><p>' + esc(m.get('account') or 'not set') + ' through '
            + esc(m.get('smtp_host') or '?') + ':' + esc(m.get('smtp_port') or '?') + '. App password '
            + ('set' if m.get('password_set') else '<b>not set</b>')
            + (f', changed {when(m["password_changed"])}' if m.get('password_changed') else '') + '.</p>'
            '<form method="post" action="/change" autocomplete="off"><input type="hidden" name="csrf" value="' + csrf + '">'
            '<input type="hidden" name="action" value="smtp"><label for="h">Mail server</label>'
            '<input id="h" name="host" value="smtp.gmail.com" required maxlength="253"><label for="p">Port</label>'
            '<input id="p" name="port" value="587" required maxlength="4"><label for="u">Account (the full address)</label>'
            '<input id="u" name="user" type="email" required maxlength="254"><label for="s">App password '
            '(Google Account, Security, App passwords; empty keeps the current one)</label>'
            '<input id="s" name="secret" type="password" autocomplete="new-password" maxlength="200">'
            '<button>Save: mail me a code to confirm</button></form></div>'
            '<form method="post" action="/mail/test"><input type="hidden" name="csrf" value="' + csrf + '">'
            '<button>Send a test to every list</button></form><p><a href="/">Back</a></p>')
    return page('host-guard mail', body, sess['csrf'], sess['email'])


def _static_hash(name):
    """sha384 of a static file for Subresource Integrity, or '' when the file is missing."""
    try:
        with open(STATIC_PATHS[name], 'rb') as f:
            import base64
            return 'sha384-' + base64.b64encode(hashlib.sha384(f.read()).digest()).decode()
    except OSError:
        return ''


def app_shell(sess):
    """The dashboard page: a frame the dashboard's own script fills from /api/status. Every value
    in it is escaped; the script and the chart library load only from this server, with their
    hash checked by the browser."""
    s = status()
    hashes = {n: _static_hash(n) for n in STATIC_FILES}
    if not all(hashes.values()):
        return None
    v = {n: h[7:19].replace('/', '_').replace('+', '-') for n, h in hashes.items()}
    nav = ''.join(f'<a href="#{k}" data-view="{k}">{esc(label)}</a>' for k, label in (
        ('overview', 'Overview'), ('threats', 'Threat hunting'), ('vulns', 'Vulnerabilities'),
        ('bulletins', 'Bulletins'), ('integrity', 'Integrity'), ('sources', 'Sources'), ('activity', 'Mail activity'),
        ('mail', 'Mail and alerting')))
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>host-guard: {esc(s.get("site", ""))}</title>'
            f'<link rel="stylesheet" href="/static/app.css?v={v["app.css"]}" integrity="{hashes["app.css"]}">'
            f'<script src="/static/echarts.min.js?v={v["echarts.min.js"]}" integrity="{hashes["echarts.min.js"]}" defer></script>'
            f'<script src="/static/app.js?v={v["app.js"]}" integrity="{hashes["app.js"]}" defer></script></head>'
            f'<body data-csrf="{esc(sess["csrf"])}"><aside><div class="brand">host-guard<small>{esc(s.get("site", ""))}</small></div>'
            f'<nav>{nav}<hr><a href="/advisories">Approvals</a><a href="/bans">Bans (no script)</a>'
            '<a href="/mail">Mail (no script)</a><a href="/audit">Audit log</a><a href="/classic">Classic view</a></nav></aside>'
            '<div class="main"><header><h1 id="title">Overview</h1><span id="platform" class="chip"></span>'
            '<span id="fresh" class="muted"></span>'
            f'<span class="who">{esc(sess["email"])}</span><form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}"><button>Sign out</button></form></header>'
            '<noscript><p class="err">The dashboard draws with script. <a href="/classic">The classic view</a> has '
            'the same status without it.</p></noscript><main id="app"><p class="muted">Loading...</p></main></div>'
            '</body></html>').encode()


def last_read(s):
    if s.get('failing'):
        return 'failing: ' + esc(s.get('error', ''))
    return 'read ' + when(s.get('ok_at')) if s.get('ok_at') else 'not read yet'


def remove_form(sess, s):
    return (f'{esc(s.get("by", ""))}<form method="post" action="/sources/change">'
            f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}"><input type="hidden" name="action" value="remove">'
            f'<input type="hidden" name="id" value="{esc(s.get("id"))}"><button>Remove</button></form>')


def sources_page(sess, msg='', err='', form=None):
    """The sources host-guard reads for advisories, and a form to add or remove the admins' own."""
    form = form or {}
    try:
        with open(C['STATUS_FILE'], encoding='utf-8') as f:
            srcs = json.load(f).get('sources') or []
    except (FileNotFoundError, PermissionError, ValueError):
        srcs = []
    rows = ''.join(
        f'<tr><td>{esc(s.get("kind"))}</td><td>{esc(s.get("name"))}<br><span class="muted">{esc(s.get("url"))}</span></td>'
        f'<td>{last_read(s)}</td>'
        f'<td>{remove_form(sess, s) if s.get("added") else "built in"}</td></tr>'
        for s in srcs)
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    body = (f'{note}{bad}<div class="card"><h2>Sources</h2><p class="muted">Official sources decide (CISA KEV, OSV, '  # nosec B608 (HTML)
            'NVD, vendor advisories). News, research labs and the sources added here are context: what they say about '
            'software on this server goes into the advisory mails, but they never start a fix.</p>'
            '<table><tr><th>Kind</th><th>Source</th><th>Last read</th><th></th></tr>'
            f'{rows or "<tr><td colspan=4>No status yet.</td></tr>"}</table></div>'
            '<div class="card"><h2>Add a source you trust</h2><form method="post" action="/sources/change">'
            f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}"><input type="hidden" name="action" value="add">'
            f'<label for="n">Name</label><input id="n" name="name" required maxlength="80" value="{esc(form.get("name", ""))}">'
            f'<label for="u">Address (https)</label><input id="u" name="url" type="url" required maxlength="400" '
            f'placeholder="https://" value="{esc(form.get("url", ""))}">'
            '<label for="f">What it is</label><select id="f" name="fmt"><option value="feed">an RSS or Atom feed</option>'
            '<option value="page">a web page (read as text, through the reader when one is set)</option></select>'
            '<button>Add: mail me a code to confirm</button></form>'
            '<p class="muted">Every change needs a fresh code from your mailbox, even while you are signed in, and '
            'every admin is mailed about it.</p></div><p><a href="/">Back</a></p>')
    return page('host-guard advisory sources', body, sess['csrf'], sess['email'])


def status():
    try:
        with open(C['STATUS_FILE'], encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, PermissionError, ValueError):
        return {}


def approve_form(sess, verb, target, label, what=''):
    return (f'<form method="post" action="/change" class="inline"><input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
            f'<input type="hidden" name="action" value="approve"><input type="hidden" name="verb" value="{esc(verb)}">'
            f'<input type="hidden" name="target" value="{esc(target)}"><input type="hidden" name="what" value="{esc(what)}">'
            f'<button>{esc(label)}</button></form>')


def advisories_page(sess, msg='', err=''):
    """Open Critical and Moderate findings with Fix now and Hold, a pending reboot, and who
    approved what through which channel (email, dashboard, console)."""
    s = status()
    rows = ''.join(
        f'<tr><td>{esc(a.get("tier"))}</td><td>{esc(a.get("name"))} on {esc(a.get("where"))}<br>'
        f'<span class="muted">{esc(a.get("vuln"))} . {esc(a.get("status"))}'
        f'{" by " + esc(a.get("held_by")) if a.get("held_by") else ""}'
        f'{", automatic fix " + when(a.get("due")) if a.get("due") and a.get("status") == "open" else ""}</span></td><td>'
        + (approve_form(sess, 'fix', a.get('id', ''), 'Fix now', f'{a.get("name")}: {a.get("vuln")}')
           + (approve_form(sess, 'hold', a.get('id', ''), 'Hold', f'{a.get("name")}: {a.get("vuln")}')
              if a.get('status') in ('open', 'not applied') else '')
           if a.get('fixable') else '<span class="muted">fixed by hand</span>') + '</td></tr>'
        for a in s.get('advisories') or [])
    ap = s.get('approvals') or {}
    waiting = ''.join(
        f'<tr><td>{esc(w.get("action"))} {esc(w.get("target"))}</td><td>{esc(w.get("summary"))}</td><td>'
        f'{len(w.get("approvals") or [])} of {esc(w.get("need"))}: '
        + esc(', '.join(f'{x.get("by")} ({x.get("channel")})' for x in w.get('approvals') or []) or 'none yet')
        + f'<br><span class="muted">until {when(w.get("expires"))}</span></td></tr>'
        for w in ap.get('waiting') or [])
    log = ''.join(f'<tr><td>{when(x.get("at"))}</td><td>{esc(x.get("channel"))}</td><td>{esc(x.get("by"))}</td>'
                  f'<td>{esc(x.get("action"))} {esc(x.get("target"))}</td><td>{esc(x.get("result"))}</td></tr>'
                  for x in reversed(ap.get('log') or []))
    reboot = ('<div class="card"><h2>Reboot</h2><p>Security updates need a reboot. It happens in the maintenance '
              'window after a backup; to reboot now, two admins approve (a backup is taken first).</p>'
              + approve_form(sess, 'reboot', 'now', 'Approve a reboot now') + '</div>') if s.get('reboot_needed') else ''
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    body = (f'{note}{bad}<div class="card"><h2>Open findings</h2><p class="muted">Critical and Moderate findings of '
            'the advisories (hostguard shield). Every button needs a fresh code from your mailbox and is mailed to every '
            'admin.</p><table><tr><th>Tier</th><th>Finding</th><th></th></tr>'
            f'{rows or "<tr><td colspan=3>None open.</td></tr>"}</table></div>{reboot}'
            '<div class="card"><h2>Waiting for approval</h2><table><tr><th>Action</th><th>What</th><th>Approved</th></tr>'
            f'{waiting or "<tr><td colspan=3>Nothing waits.</td></tr>"}</table></div>'
            '<div class="card"><h2>Approvals log</h2><p class="muted">Who approved what, and how: by email reply, on '
            'this dashboard or on the server (sudo hostguard approvals has the full log).</p>'
            '<table><tr><th>When</th><th>How</th><th>Who</th><th>Action</th><th>Result</th></tr>'
            f'{log or "<tr><td colspan=5>Nothing yet.</td></tr>"}</table></div><p><a href="/">Back</a></p>')
    return page('host-guard advisories', body, sess['csrf'], sess['email'])


def confirm_page(sess, summary, msg='', err=''):
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    return page('host-guard: confirm a change', f'<form class="login" method="post" action="/confirm">{note}{bad}'
                f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
                f'<p>Confirm: <b>{esc(summary)}</b></p>'
                '<label for="c">6-digit code from the mail</label><input id="c" name="code" inputmode="numeric" '
                'autocomplete="one-time-code" pattern="[0-9]{6}" required maxlength="6">'
                '<button>Confirm</button><p class="muted"><a href="/">Cancel</a></p></form>',
                sess['csrf'], sess['email'])


def email_page(pre, msg=''):
    err = f'<p class="err">{esc(msg)}</p>' if msg else ''
    return page('host-guard sign-in', f'<form class="login" method="post" action="/login">{err}'
                f'<input type="hidden" name="csrf" value="{esc(pre)}">'
                '<label for="e">Admin email address</label><input id="e" name="email" type="email" '
                'autocomplete="email" required maxlength="254">'
                '<button>Send me a sign-in code</button>'
                '<p class="muted">A code goes to that address if it is one of this server\'s admins. No password.</p></form>')


def code_page(pre, email, msg='', err=''):
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    return page('host-guard sign-in', f'<form class="login" method="post" action="/login/code">{note}{bad}'
                f'<input type="hidden" name="csrf" value="{esc(pre)}">'
                f'<input type="hidden" name="email" value="{esc(email)}">'
                f'<p>Code for <b>{esc(email)}</b></p>'
                '<label for="c">6-digit code from the mail</label><input id="c" name="code" inputmode="numeric" '
                'autocomplete="one-time-code" pattern="[0-9]{6}" required maxlength="6">'
                '<button>Sign in</button><p class="muted"><a href="/login">Use another address or ask for a new code</a></p>'
                '</form>')


# ---------------------------------------------------------------- HTTP
HEADERS = {
    'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; "
                               "base-uri 'none'",
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store', 'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
}

# the dashboard page and its two files: script only from this server (no inline, no eval)
APP_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
           "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


def allowed_hosts():
    port = C['PORT']
    hosts = {f'127.0.0.1:{port}', f'localhost:{port}', '127.0.0.1', 'localhost', f'[::1]:{port}'}
    hosts |= {h.strip().lower() for h in C['ALLOWED_HOSTS'].split(',') if h.strip()}
    return hosts


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'host-guard'
    sys_version = ''
    timeout = 20                                          # a slow or stalled client is dropped

    def log_message(self, fmt, *args):                    # no query strings or cookies in logs
        sys.stderr.write(f'{self.client_address[0]} {self.command} {urllib.parse.urlsplit(self.path).path}\n')

    def ip(self):
        peer = self.client_address[0]
        if C['TRUST_PROXY'] == '1' and ipaddress.ip_address(peer.split('%')[0]).is_loopback:
            last = (self.headers.get('X-Forwarded-For') or '').split(',')[-1].strip()
            try:
                return str(ipaddress.ip_address(last))
            except ValueError:
                pass
        return peer

    def cookies(self):
        out = {}
        for part in (self.headers.get('Cookie') or '').split(';'):
            if '=' in part:
                k, v = part.strip().split('=', 1)
                out[k] = v
        return out

    def send(self, code, body=b'', ctype='text/html; charset=utf-8', cookies=(), location=None, extra=None):
        self.send_response(code)
        for k, v in dict(HEADERS, **(extra or {})).items():
            self.send_header(k, v)
        if C['COOKIE_SECURE'] == '1':
            self.send_header('Strict-Transport-Security', 'max-age=31536000')
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for c in cookies:
            self.send_header('Set-Cookie', c)
        if location:
            self.send_header('Location', location)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def cookie(self, name, value, max_age=None):
        parts = [f'{name}={value}', 'Path=/', 'HttpOnly', 'SameSite=Strict']
        if C['COOKIE_SECURE'] == '1':
            parts.append('Secure')
        if max_age is not None:
            parts.append(f'Max-Age={max_age}')
        return '; '.join(parts)

    def host_ok(self):
        return (self.headers.get('Host') or '').lower() in allowed_hosts()

    def form(self):
        raw = (self.headers.get('Content-Length') or '0').strip()
        if not raw.isdigit() or int(raw) > MAX_BODY:     # no negative, signed or huge length
            return None
        n = int(raw)
        if (self.headers.get('Content-Type') or '').split(';')[0] != 'application/x-www-form-urlencoded':
            return None
        data = urllib.parse.parse_qs(self.rfile.read(n).decode('utf-8', 'replace'), max_num_fields=10)
        return {k: v[0] for k, v in data.items()}

    def do_HEAD(self):
        self.do_GET()

    def asker(self, cookies):
        """The hg_ask cookie names the browser a code belongs to; a new one if it has none."""
        ask = cookies.get('hg_ask', '')
        if not re.fullmatch(r'[A-Za-z0-9_-]{32,64}', ask):
            ask = secrets.token_urlsafe(32)
        return sha('ask:' + ask), self.cookie('hg_ask', ask, int(float(C['CODE_MIN']) * 60) + 300)

    def fresh_pre(self):
        pre = secrets.token_urlsafe(24)
        return pre, [self.cookie('hg_pre', pre, 900)]

    def do_GET(self):
        if not self.host_ok():
            return self.send(400, b'bad host', 'text/plain')
        route = urllib.parse.urlsplit(self.path).path
        if route == '/style.css':
            return self.send(200, CSS, 'text/css; charset=utf-8')
        if route.startswith('/static/'):
            fixed = STATIC_PATHS.get(route[len('/static/'):])    # a fixed table: no path is built from the request
            if fixed is None:
                return self.send(404, b'not found', 'text/plain')
            try:
                with open(fixed, 'rb') as f:
                    data = f.read()
            except OSError:
                return self.send(404, b'not found', 'text/plain')
            return self.send(200, data, STATIC_FILES[os.path.basename(fixed)], extra={'Cache-Control': 'private, max-age=86400'})
        con = db()
        try:
            # the dashboard's polling keeps a session only while its admin moves or types
            sess = get_session(con, self.cookies().get('hg_s'),
                               touch=route != '/api/status' or self.headers.get('X-HG-Active') == '1')
            if route == '/api/status':
                if not sess:
                    return self.send(401, b'{"signin": true}', 'application/json')
                try:                                      # root's file as it is: no parse and dump per poll
                    with open(C['STATUS_FILE'], 'rb') as f:
                        data = f.read(16 * 1024 * 1024)
                except OSError:
                    data = b'{}'
                return self.send(200, data, 'application/json')
            if route == '/login' or not sess:
                pre, ck = self.fresh_pre()
                return self.send(200, email_page(pre), cookies=ck)
            if route == '/':
                shell = app_shell(sess)
                if shell is None:                         # the dashboard's files are missing: the classic view
                    return self.send(200, dashboard(sess))
                return self.send(200, shell, extra={'Content-Security-Policy': APP_CSP})
            if route == '/classic':
                return self.send(200, dashboard(sess))
            if route == '/bans':
                return self.send(200, bans_page(sess))
            if route == '/mail':
                return self.send(200, mail_page(sess))
            if route == '/sources':
                return self.send(200, sources_page(sess))
            if route == '/advisories':
                return self.send(200, advisories_page(sess))
            if route == '/confirm':
                row = con.execute('SELECT data FROM changes WHERE sess = ?', (sess['hash'],)).fetchone()
                if row:
                    return self.send(200, confirm_page(sess, describe(json.loads(row[0]))))
                return self.send(200, advisories_page(sess, err='No change is waiting for a code.'))
            if route == '/audit':
                rows = con.execute('SELECT at, ip, event, detail FROM audit ORDER BY at DESC LIMIT 200').fetchall()
                body = '<div class="card"><table><tr><th>When</th><th>From</th><th>Event</th><th>Detail</th></tr>' + ''.join(
                    f'<tr><td>{when(a)}</td><td>{esc(i)}</td><td>{esc(e)}</td><td>{esc(d)}</td></tr>' for a, i, e, d in rows
                ) + '</table></div><p><a href="/">Back</a></p>'
                return self.send(200, page('host-guard audit log', body, sess['csrf'], sess['email']))
            return self.send(404, page('Not found', '<p>Not found. <a href="/">Back</a></p>', sess['csrf'], sess['email']))
        finally:
            con.close()

    def same_origin(self):
        """A form post must come from the panel's own page: a browser names the page's origin
        (Origin) and whether it is another site (Sec-Fetch-Site). Either one pointing elsewhere is
        refused, on top of the form token and the SameSite=Strict cookie."""
        site = self.headers.get('Sec-Fetch-Site')
        if site and site not in ('same-origin', 'none'):
            return False
        origin = self.headers.get('Origin')
        if origin is None:
            return True                                    # not sent by every client; the form token still is
        if origin == 'null':                               # what browsers send under Referrer-Policy: no-referrer;
            return site == 'same-origin'                   # then the browser's own Sec-Fetch-Site decides
        return urllib.parse.urlsplit(origin).netloc.lower() in allowed_hosts()

    def do_POST(self):
        if not self.host_ok():
            return self.send(400, b'bad host', 'text/plain')
        if not self.same_origin():
            con = db()
            try:
                audit(con, self.ip(), 'cross-site post', (self.headers.get('Origin') or '')[:80])
            finally:
                con.close()
            return self.send(403, b'cross-site request refused', 'text/plain')
        route = urllib.parse.urlsplit(self.path).path
        f = self.form()
        if f is None:
            return self.send(400, b'bad request', 'text/plain')
        con = db()
        try:
            cookies = self.cookies()
            if route in ('/login', '/login/code'):
                pre = cookies.get('hg_pre', '')
                if not pre or not hmac.compare_digest(pre.encode(), (f.get('csrf') or '').encode()):
                    audit(con, self.ip(), 'csrf', route)
                    return self.send(403, b'form expired, reload the page', 'text/plain')
                new_pre, ck = self.fresh_pre()
                email = norm(f.get('email'))
                owner, ask_cookie = self.asker(cookies)
                if route == '/login':
                    ok, msg = request_code(con, self.ip(), f.get('email', ''), owner)
                    if not ok:
                        return self.send(400, email_page(new_pre, msg), cookies=ck)
                    return self.send(200, code_page(new_pre, email, msg), cookies=ck + [ask_cookie])
                token, msg = sign_in(con, self.ip(), email, f.get('code', ''), owner if 'hg_ask' in cookies else '')
                if not token:
                    return self.send(401, code_page(new_pre, email, err=msg), cookies=ck)
                old = get_session(con, cookies.get('hg_s'))
                if old:
                    con.execute('DELETE FROM sessions WHERE token_hash = ?', (old['hash'],))
                return self.send(303, cookies=[self.cookie('hg_s', token), self.cookie('hg_pre', '', 0),
                                               self.cookie('hg_ask', '', 0)], location='/')
            sess = get_session(con, cookies.get('hg_s'))
            if not sess or not hmac.compare_digest(sess['csrf'].encode(), (f.get('csrf') or '').encode()):
                audit(con, self.ip(), 'csrf', route)
                return self.send(403, b'forbidden', 'text/plain')
            if route in ('/change', '/sources/change'):
                if f.get('action') in ('ban', 'unban', 'recipient-add', 'recipient-remove', 'smtp'):
                    ch, msg = start_change(con, self.ip(), sess, f)
                    if not ch:
                        bad = bans_page if f.get('action') in ('ban', 'unban') else mail_page
                        return self.send(400, bad(sess, err=msg))
                    return self.send(200, confirm_page(sess, describe(ch), msg=msg))
                back = advisories_page if f.get('action') == 'approve' else sources_page
                ch, msg = start_change(con, self.ip(), sess, f)
                if not ch:
                    return self.send(400, back(sess, err=msg) if back is advisories_page else back(sess, err=msg, form=f))
                return self.send(200, confirm_page(sess, describe(ch), msg=msg))
            if route in ('/confirm', '/sources/confirm'):
                row = con.execute('SELECT data FROM changes WHERE sess = ?', (sess['hash'],)).fetchone()
                kind = json.loads(row[0]).get('action') if row else ''
                back = {'approve': advisories_page, 'ban': bans_page, 'unban': bans_page, 'recipient-add': mail_page,
                        'recipient-remove': mail_page, 'smtp': mail_page}.get(kind, sources_page)
                ok, msg = confirm_change(con, self.ip(), sess, f.get('code', ''))
                if not ok:
                    row = con.execute('SELECT data FROM changes WHERE sess = ?', (sess['hash'],)).fetchone()
                    if row:
                        return self.send(401, confirm_page(sess, describe(json.loads(row[0])), err=msg))
                    return self.send(401, back(sess, err=msg))
                return self.send(200, back(sess, msg=msg))
            if route == '/mail/test':
                outbox('test-mail', sess['email'])
                audit(con, self.ip(), 'mail test asked', sess['email'])
                return self.send(200, mail_page(sess, msg='The server mails every list once (at most every 10 minutes).'))
            if route == '/logout':
                con.execute('DELETE FROM sessions WHERE token_hash = ?', (sess['hash'],))
                audit(con, self.ip(), 'sign-out', sess['email'])
                return self.send(303, cookies=[self.cookie('hg_s', '', 0)], location='/login')
            return self.send(404, b'not found', 'text/plain')
        finally:
            con.close()


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32


def make_server():
    bind = C['BIND']
    if not ipaddress.ip_address(bind).is_loopback and C['ALLOW_REMOTE'] != '1':
        raise SystemExit(f'BIND={bind} is not a loopback address; set ALLOW_REMOTE=1 (and ALLOWED_HOSTS) to allow it')
    if ':' in bind:
        Server.address_family = __import__('socket').AF_INET6
    return Server((bind, int(C['PORT'])), Handler)


# ---------------------------------------------------------------- command line
def main(argv):
    if argv == ['serve']:
        srv = make_server()
        print(f'host-guard panel on http://{C["BIND"]}:{C["PORT"]}', flush=True)
        srv.serve_forever()
    elif argv and argv[0] == 'audit':
        n = int(argv[1]) if len(argv) > 1 and argv[1].isdigit() else 50
        for a, i, e, d in db().execute('SELECT at, ip, event, detail FROM audit ORDER BY at DESC LIMIT ?', (n,)):
            print(*(''.join(ch if ch.isprintable() else '?' for ch in str(x)) for x in (when(a), i, e, d)))   # no terminal escapes
    elif argv == ['logout-all']:
        con = db()
        n = con.execute('DELETE FROM sessions').rowcount
        con.execute('DELETE FROM changes')
        audit(con, 'console', 'everyone signed out', f'{n} session(s)')
        print(f'{n} session(s) ended: everyone signs in again with a new code')
    elif argv and argv[0] == 'init-admin':
        print('There is no panel password any more: the admins sign in with their email address and a code mailed '
              'to it. The admins are MAIL_TO (or PANEL_ADMINS) in /etc/host-guard/guard.conf.')
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == '__main__':
    main(sys.argv[1:])
