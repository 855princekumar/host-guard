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
    further guesses (a right code still gets in): a blocked try is answered 429 with
    Retry-After, a wrong code 401.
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
    'BASE_PATH': '',
    # 0.7: a session is bound to the browser (User-Agent) and address that signed in. observe: a
    # session used from another one is mailed to every admin; enforce: it also ends; off: neither
    'SESSION_BIND': 'observe',
}
BASE_RE = re.compile(r'(/[a-z0-9][a-z0-9-]{0,39})?')   # '' or one path segment such as /host-guard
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


def base():
    """The URL prefix the panel is served under behind a proxy (BASE_PATH), '' by default."""
    b = C.get('BASE_PATH', '').rstrip('/')
    return b if BASE_RE.fullmatch(b) else ''


def with_base(body):
    """Pages are written with root paths; behind a proxy every link, form, image and script
    gets the prefix, and <html> tells the script it (data-base)."""
    b = base()
    if not b:
        return body
    bb = b.encode()
    for attr in (b'href="/', b'action="/', b'src="/'):
        body = re.sub(re.escape(attr) + rb'(?!/)', attr[:-1] + bb + b'/', body)
    return body.replace(b'<html lang="en">', b'<html lang="en" data-base="' + bb + b'">')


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
CREATE TABLE IF NOT EXISTS seen (email TEXT NOT NULL, tab TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY (email, tab));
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
    if 'bind' not in cols:                                      # 0.7: the browser and address of the sign-in
        con.execute("ALTER TABLE sessions ADD COLUMN bind TEXT NOT NULL DEFAULT ''")
        con.execute('ALTER TABLE sessions ADD COLUMN replay REAL NOT NULL DEFAULT 0')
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


BLOCKED = 'Too many failed sign-ins. Try again later.'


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
            return False, BLOCKED
        audit(con, ip, 'code failed', e or '(no address)')
        return False, 'That code is not valid. Ask for a new one.'
    con.execute('DELETE FROM codes WHERE email = ? AND owner = ?', (e, owner))       # single use
    return True, ''


def sign_in(con, ip, email, code, owner, bind=''):
    """Returns (session token or None, message). The code is single use: it is deleted on
    success, and burned after CODE_TRIES wrong tries or CODE_MIN minutes. Only the browser
    that asked for it (`owner`) can use it."""
    e = norm(email)
    with _lock:
        ok, msg = check_code(con, ip, e, code, owner)
        if not ok:
            return None, msg
        audit(con, ip, 'sign-in', e)
        token = new_session(con, ip, e, bind)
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
def new_session(con, ip, email, bind=''):
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    t = time.time()
    con.execute('INSERT INTO sessions (token_hash, csrf, created, seen, ip, email, bind) VALUES (?, ?, ?, ?, ?, ?, ?)',
                (sha(token), csrf, t, t, ip, email, bind))
    return token


def binding(user_agent, ip):
    """What a session is bound to: a hash of the browser's User-Agent, and the address."""
    return sha(user_agent or '')[:32] + '|' + (ip or '')


def get_session(con, token, touch=True, bind=None, ip=''):
    if not token or len(token) > 100:
        return None
    row = con.execute('SELECT token_hash, csrf, created, seen, email, bind, replay FROM sessions WHERE token_hash = ?',
                      (sha(token),)).fetchone()
    if not row or not row[4]:
        return None
    t = time.time()
    if t - row[3] > float(C['IDLE_MIN']) * 60 or t - row[2] > float(C['MAX_HOURS']) * 3600:
        con.execute('DELETE FROM sessions WHERE token_hash = ?', (row[0],))
        return None
    mode = C.get('SESSION_BIND', 'observe')
    if bind is not None and row[5] and mode in ('observe', 'enforce') and not hmac.compare_digest(row[5], bind):
        # a session used from another browser or address: a stolen cookie, most likely
        enforce = mode == 'enforce'
        audit(con, ip, 'session used elsewhere' + (', ended' if enforce else ''), row[4])
        if not row[6]:                                          # one mail per session, not per request
            con.execute('UPDATE sessions SET replay = ? WHERE token_hash = ?', (t, row[0]))
            try:
                outbox('session-replay', row[4], ip=ip, enforced=enforce)
            except OSError:
                pass
        if enforce:
            con.execute('DELETE FROM sessions WHERE token_hash = ?', (row[0],))
            return None
    if touch:
        con.execute('UPDATE sessions SET seen = ? WHERE token_hash = ?', (t, row[0]))
    return {'hash': row[0], 'csrf': row[1], 'email': row[4]}


# ---------------------------------------------------------------- pages
CSS = b'''*{box-sizing:border-box}
body{margin:0;font:14px/1.5 Inter,"Segoe UI Variable","Segoe UI",system-ui,sans-serif;background:#f9fafb;color:#1f2937}
header{display:flex;align-items:center;gap:12px;padding:0 20px;height:58px;background:#fff;border-bottom:1px solid #e5e7eb}
h1{font-size:17px;margin:0;font-weight:700;color:#111827;letter-spacing:-.3px}h2{font-size:14px;margin:0 0 10px;color:#111827}
h1::before{content:"";display:inline-block;width:12px;height:12px;border-radius:3px;background:#1a56db;
margin-right:10px;vertical-align:-1px}
main{max-width:1100px;margin:0 auto;padding:28px 20px}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(320px,1fr))}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:16px 18px;overflow:auto;
box-shadow:0 1px 3px rgba(0,0,0,.08);margin-bottom:16px}
table{border-collapse:collapse;width:100%;font-size:13px}
td,th{padding:8px 10px;text-align:left;vertical-align:top;border-bottom:1px solid #f3f4f6}
th{color:#6b7280;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.5px;white-space:nowrap;background:#f9fafb}
.bad{color:#dc2626;font-weight:600}.ok{color:#059669;font-weight:600}
form.login{max-width:380px;margin:9vh auto;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:28px;
box-shadow:0 4px 16px rgba(0,0,0,.08)}
label{display:block;margin:12px 0 6px;font-size:13px;font-weight:500;color:#374151}
input,select{width:100%;padding:8px 12px;border:1px solid #d1d5db;border-radius:8px;font:inherit;background:#fff;color:#1f2937}
input:focus,select:focus{outline:none;border-color:#1a56db;box-shadow:0 0 0 3px rgba(26,86,219,.12)}
button{margin-top:14px;padding:8px 16px;border:0;border-radius:8px;background:#1a56db;color:#fff;font:500 13.5px inherit;cursor:pointer}
button:hover{background:#1044b0}
.err{color:#dc2626}.note{color:#059669}.muted{color:#6b7280;font-size:12.5px}pre{white-space:pre-wrap;margin:0;font-size:12.5px}
a{color:#1a56db;text-decoration:none}.who{margin-left:auto;font-size:13px;color:#6b7280}header form{margin:0}
header button{margin:0;background:#fff;color:#374151;border:1px solid #e5e7eb}
form.inline{display:inline-block;margin-right:6px}form.inline button{margin-top:4px;padding:5px 10px;font-size:12.5px}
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


_ICONS = {}


def svg(name):
    """An icon as inline SVG: path data of Bootstrap Icons (MIT), read once from the dashboard's own
    script, so the pages without script look the same and nothing is fetched."""
    if not _ICONS:
        try:
            with open(STATIC_PATHS['app.js'], encoding='utf-8') as f:
                m = re.search(r'const ICONS = (\{.*?\});\n', f.read(), re.S)
            _ICONS.update(json.loads(m.group(1)) if m else {'_': ''})
        except (OSError, ValueError):
            _ICONS['_'] = ''
    return f'<svg class="bi" viewBox="0 0 16 16" aria-hidden="true">{_ICONS.get(name, "")}</svg>'


NAV = [('Monitor', [('/#overview', 'speedometer2', 'Overview', 'overview'), ('/#bulletins', 'megaphone', 'Bulletins', 'bulletins'),
                    ('/#integrity', 'fingerprint', 'Integrity', 'integrity'),
                    ('/#activity', 'envelope-paper', 'Mail activity', 'activity')]),
       ('Respond', [('/#threats', 'crosshair', 'Threat hunting', 'threats'), ('/#vulns', 'bug', 'Vulnerabilities', 'vulns'),
                    ('/advisories', 'check2-square', 'Approvals', '')]),
       ('Configure', [('/#sources', 'rss', 'Sources', 'sources'), ('/#mail', 'bell', 'Mail and alerting', 'mail')])]
FOOT = [('/classic', 'layout-text-window', 'Classic view'), ('/bans', 'slash-circle', 'Bans'), ('/mail', 'envelope-check', 'Mail'),
        ('/sources', 'rss', 'Sources'), ('/audit', 'journal-text', 'Audit log')]
# the pages without script: their title, a line under it, and the sidebar entry they light up
PAGES = {'host-guard': ('Classic view', 'The same status as the dashboard, without any script.', '/classic'),
         'host-guard bans': ('Bans', 'fail2ban: who is banned now; ban or unban an address.', '/bans'),
         'host-guard mail': ('Mail', 'Who is mailed at which severity, and the outgoing account.', '/mail'),
         'host-guard advisory sources': ('Sources', 'Where host-guard reads its advisories, and your own references.', '/sources'),
         'host-guard advisories': ('Approvals', 'Open findings with Fix now and Hold, what waits for approval, and who approved what.',
                                   '/advisories'),
         'host-guard: confirm a change': ('Confirm a change', 'Type the code from the mail the server just sent you.', ''),
         'host-guard audit log': ('Audit log', 'Sign-ins, codes, changes and refusals, newest first.', '/audit'),
         'Not found': ('Not found', '', '')}


SEEN_TABS = ('threats', 'integrity', 'bulletins')


def badge_counts(email, st):
    """The numbers on the sidebar, for one admin: [count, colour] per view.
    Open problems and open findings stay until they are resolved; new bans, host events and
    bulletins worth a look count only what came after this admin last opened that view (never
    opened: the last 24 hours)."""
    g = st.get('gui') or {}
    con = db()
    try:
        seen = dict(con.execute('SELECT tab, at FROM seen WHERE email = ?', (email,)).fetchall())
    finally:
        con.close()

    def newer(items, tab, keep=lambda x: True):
        t = float(seen.get(tab) or time.time() - 86400)
        return sum(1 for x in items or [] if isinstance(x, dict) and float(x.get('at') or 0) > t and keep(x))
    adv = st.get('advisories') or []
    crit = sum(1 for a in adv if a.get('tier') == 'Critical')
    mod = sum(1 for a in adv if a.get('tier') == 'Moderate')
    return {'overview': [len(st.get('open_problems') or []), 'crit'],
            'vulns': [crit + mod, 'crit' if crit else 'warn'],
            'threats': [newer(g.get('ban_log'), 'threats'), 'warn'],
            'integrity': [newer(g.get('events'), 'integrity'), 'warn'],
            'bulletins': [newer(g.get('bulletins'), 'bulletins', lambda b: b.get('made') or b.get('platform') or b.get('action')),
                          'crit']}


def mark_seen(email, tab):
    if tab in SEEN_TABS:
        con = db()
        try:
            con.execute('INSERT OR REPLACE INTO seen (email, tab, at) VALUES (?, ?, ?)', (email, tab, time.time()))
        finally:
            con.close()


def chrome(sess, site, active='', st=None):
    """The top bar and the sidebar every signed-in page shares (the dashboard and the pages without
    script): the same links, icons and look."""
    counts = badge_counts(sess['email'], st if st is not None else status())

    def item(href, icon, label, view=''):
        on = ' active' if href == active else ''
        n, tone = counts.get(view, [0, ''])
        badge = (f'<span class="nav-badge{" warn" if tone == "warn" else ""}" data-badge="{view}"'
                 + (f'>{n}</span>' if n else ' hidden></span>')) if view else ''
        return (f'<a class="nav-item{on}" href="{href}"' + (f' data-view="{view}"' if view else '')
                + f'>{svg(icon)}<span>{esc(label)}</span>{badge}</a>')
    nav = ''.join(f'<div class="nav-section">{esc(sec)}</div>' + ''.join(item(*i) for i in items) for sec, items in NAV)
    nav += ('<div class="sidebar-footer"><div class="nav-section">Without script</div>'
            + ''.join(item(h, i, t) for h, i, t in FOOT) + '</div>')
    who = sess['email']
    parts = [p for p in re.split(r'[._+-]', who.split('@')[0]) if p]
    initials = ((parts[0][:1] + parts[1][:1]) if len(parts) > 1 else who[:2]).upper() or '?'
    platform, fresh, fresh_cls = '', 'Live', 'badge-online'
    if st is not None:                                     # a page without script: filled here, not by the script
        pf = (st.get('gui') or {}).get('platform') or {}
        words = ' . '.join(str(x) for x in (pf.get('name') or pf.get('cloud'), pf.get('region'), pf.get('type')) if x)
        platform = (svg('cloud') + esc(words)) if words else ''
        age = time.time() - float(st.get('generated') or 0)
        fresh = 'Status ' + (f'{int(age)} s' if age < 90 else f'{int(age // 60)} min') + ' old'
        fresh_cls = 'badge-stale' if age > 1200 else 'badge-online'
    return ('<header class="topbar"><a class="topbar-brand" href="/#overview"><span class="brand-icon">' + svg('shield-check')
            + f'</span><span>host-guard<small>{esc(site)}</small></span></a>'
            f'<div class="topbar-center"><span id="platform" class="chip">{platform}</span></div>'
            f'<div class="topbar-right"><span id="live" class="topbar-badge {fresh_cls}"><span class="badge-pulse"></span>'
            f'<span id="fresh">{esc(fresh)}</span></span>'
            f'<span class="topbar-user"><span class="user-avatar">{esc(initials)}</span><span>{esc(who)}</span></span>'
            f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
            f'<button class="btn btn-outline btn-sm">{svg("box-arrow-right")}Sign out</button></form></div></header>'
            f'<aside class="sidebar">{nav}</aside>')


def views_switch(here):
    """Dashboard and Classic view, side by side in every page's header."""
    return ('<div class="page-actions">'
            + f'<a class="btn btn-sm{" btn-outline" if here != "dash" else ""}" href="/#overview">{svg("speedometer2")}Dashboard</a>'
            + f'<a class="btn btn-sm{" btn-outline" if here != "classic" else ""}" href="/classic">{svg("layout-text-window")}'
            'Classic view</a></div>')


def page(title, body, csrf=None, who='', sess=None):
    if sess:                                               # signed in: the dashboard's frame, without script
        name, sub, active = PAGES.get(title, (title, '', ''))
        st = status()
        site = st.get('site', '')
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
                f'content="width=device-width,initial-scale=1"><title>{esc(name)} | host-guard</title>'
                f'<link rel="stylesheet" href="/static/app.css"></head><body>{chrome(sess, site, active, st)}'
                f'<main class="main-content classic"><div class="page-header"><div><h1 class="page-title">{esc(name)}</h1>'
                f'<div class="page-subtitle">{esc(sub)}</div></div>{views_switch("classic" if active == "/classic" else "")}</div>'
                f'{body}</main></body></html>').encode()
    out = (f'<span class="who">{esc(who)}</span><form method="post" action="/logout"><input type="hidden" name="csrf" '
           f'value="{esc(csrf)}"><button>Sign out</button></form>') if csrf else ''
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{esc(title)}</title>'
            f'<link rel="stylesheet" href="/style.css"></head><body><header><h1>{esc(title)}</h1>{out}</header>'
            f'<main>{body}</main></body></html>').encode()


def dashboard(sess):
    """The classic view: the whole status as cards, without any script."""
    try:
        with open(C['STATUS_FILE'], encoding='utf-8') as f:
            s = json.load(f)
    except (FileNotFoundError, PermissionError, ValueError) as e:
        return page('host-guard', f'<div class="card"><p class="err">No status yet ({esc(type(e).__name__)}). Is the '
                                  'host-guard-export timer running?</p></div>', sess=sess)
    age = time.time() - float(s.get('generated') or 0)
    stale = f' <span class="tag warn">{int(age // 60)} min old</span>' if age > 1200 else ''
    problems = s.get('open_problems') or []
    head = ('<div class="strip' + (' crit' if problems else '') + '"><span class="strip-icon">'
            + svg('shield-exclamation' if problems else 'shield-check') + '</span><div><div class="strip-title">'
            + (f'{len(problems)} open problem(s)' if problems else 'No open problems')
            + f'</div><div class="strip-line">{esc(s.get("site", ""))}: status of {when(s.get("generated"))}{stale}</div></div></div>')
    rows = ''.join(f'<tr><td>{when(p.get("at"))}</td><td>{esc(p.get("subject") or p.get("key"))}</td></tr>' for p in problems)
    cards = [f'<div class="card s12"><div class="card-header"><div class="card-title">{svg("exclamation-octagon")}Open problems</div></div>'
             '<div class="card-body">' + (f'<div class="table-wrap"><table>{rows}</table></div>' if problems
                                          else '<div class="empty">' + svg('check-circle') + 'none</div>') + '</div></div>']
    icons = {'health': 'activity', 'watch': 'eye', 'bans': 'slash-circle', 'backup': 'hdd-stack', 'restore_test': 'arrow-repeat',
             'scan': 'search', 'feeds': 'broadcast', 'lockdown': 'lock'}
    cards += [f'<div class="card s4"><div class="card-header"><div class="card-title">{svg(icons.get(key, "info-circle"))}{esc(label)}'
              f'</div></div><div class="card-body">{render_value(s.get(key))}</div></div>' for key, label in SECTIONS]
    mails = sorted(s.get('mails') or [], key=lambda m: -float(m.get('at') or 0))[:100]
    mail_rows = ''.join(f'<tr><td>{when(m.get("at"))}</td><td>{esc(m.get("subject", ""))}</td></tr>' for m in mails)
    cards.append('<details class="card s12 fold" open><summary class="card-header"><div class="card-title">'
                 f'{svg("envelope-paper")}Recent mails</div><div class="card-extra">{len(mails)} newest first . click to fold</div>'
                 f'</summary><div class="card-body flush"><div class="table-wrap"><table>{mail_rows}</table></div></div></details>')
    return page('host-guard', head + '<div class="grid">' + ''.join(cards) + '</div>'
                + '<p class="hint">Changes are made on the pages in the sidebar (Approvals, Bans, Mail, Sources), each '
                  'confirmed with a code from your mailbox. Everything else is changed on the server.</p>', sess=sess)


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
            '')
    return page('host-guard bans', body, sess=sess)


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
            '<button>Send a test to every list</button></form>')
    return page('host-guard mail', body, sess=sess)


def host_now():
    """Load, memory, disk and uptime now, as far as the panel's sandbox shows them (ProcSubset=pid
    hides /proc/meminfo and /proc/loadavg under systemd: then root's last export has them, written
    on every change of host-guard's state). Only what could be read is returned."""
    out = {'cpus': os.cpu_count() or 1}
    try:
        out['load1'], out['load5'], out['load15'] = os.getloadavg()
    except (OSError, AttributeError):
        pass
    try:
        mem = {}
        with open('/proc/meminfo', encoding='utf-8') as f:
            for line in f:
                k, _, v = line.partition(':')
                mem[k] = int(v.split()[0]) * 1024 if v.split() else 0
        out.update(mem_total=mem['MemTotal'], mem_avail=mem['MemAvailable'])
    except (OSError, KeyError, ValueError, IndexError):
        pass
    try:
        import shutil
        du = shutil.disk_usage('/')
        out['disk_total'], out['disk_used'] = du.total, du.used
    except OSError:
        pass
    try:
        with open('/proc/uptime', encoding='utf-8') as f:
            out['uptime'] = float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return out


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

    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>host-guard: {esc(s.get("site", ""))}</title>'
            f'<link rel="stylesheet" href="/static/app.css?v={v["app.css"]}" integrity="{hashes["app.css"]}">'
            f'<script src="/static/echarts.min.js?v={v["echarts.min.js"]}" integrity="{hashes["echarts.min.js"]}" defer></script>'
            f'<script src="/static/app.js?v={v["app.js"]}" integrity="{hashes["app.js"]}" defer></script></head>'
            f'<body data-csrf="{esc(sess["csrf"])}">{chrome(sess, s.get("site", ""), st=s)}'
            '<main class="main-content"><div class="page-header"><div><h1 class="page-title" id="title">Overview</h1>'
            '<div class="page-subtitle" id="subtitle"></div></div><div class="page-actions"><span id="actions"></span>'
            + views_switch('dash')[len('<div class="page-actions">'):]
            + '</div>'
            '<noscript><p class="err">The dashboard draws with script. <a href="/classic">The classic view</a> has '
            'the same status without it.</p></noscript><div id="app"><p class="muted">Loading...</p></div></main>'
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
            'every admin is mailed about it.</p></div>')
    return page('host-guard advisory sources', body, sess=sess)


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
        f'<tr><td><span class="tag {esc(a.get("tier"))}">{esc(a.get("tier"))}</span></td>'
        f'<td>{esc(a.get("name"))} on {esc(a.get("where"))}<br>'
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
            f'{log or "<tr><td colspan=5>Nothing yet.</td></tr>"}</table></div>')
    return page('host-guard advisories', body, sess=sess)


def confirm_page(sess, summary, msg='', err=''):
    note = f'<p class="note">{esc(msg)}</p>' if msg else ''
    bad = f'<p class="err">{esc(err)}</p>' if err else ''
    return page('host-guard: confirm a change', f'<form class="login" method="post" action="/confirm">{note}{bad}'
                f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
                f'<p>Confirm: <b>{esc(summary)}</b></p>'
                '<label for="c">6-digit code from the mail</label><input id="c" name="code" inputmode="numeric" '
                'autocomplete="one-time-code" pattern="[0-9]{6}" required maxlength="6">'
                '<button>Confirm</button><p class="muted"><a href="/advisories">Cancel</a></p></form>',
                sess=sess)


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

    def binding(self):
        return binding(self.headers.get('User-Agent', '')[:400], self.ip())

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
        if ctype.startswith('text/html'):
            body = with_base(body)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for c in cookies:
            self.send_header('Set-Cookie', c)
        if location:
            self.send_header('Location', base() + location if location.startswith('/') and not location.startswith('//') else location)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def cookie(self, name, value, max_age=None):
        parts = [f'{name}={value}', 'Path=' + (base() + '/'), 'HttpOnly', 'SameSite=Strict']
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

    def under_base(self):
        """Behind a proxy (BASE_PATH) only paths under the prefix are served, without it from here on."""
        b = base()
        if not b:
            return True
        path = urllib.parse.urlsplit(self.path).path
        if path == b:
            self.send(301, location='/')                     # the prefix is added by send()
            return False
        if not path.startswith(b + '/'):
            self.send(404, b'not found', 'text/plain')
            return False
        self.path = self.path[len(b):]
        return True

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
        if not self.under_base():
            return None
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
                               touch=not route.startswith('/api/') or self.headers.get('X-HG-Active') == '1',
                               bind=self.binding(), ip=self.ip())
            if route in ('/api/badges', '/api/seen'):
                if not sess:
                    return self.send(401, b'{"signin": true}', 'application/json')
                if route == '/api/seen':                  # the admin opened this view: its new-item count starts again
                    mark_seen(sess['email'], urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('tab', [''])[0])
                return self.send(200, json.dumps(badge_counts(sess['email'], status())).encode(), 'application/json')
            if route == '/api/host':
                if not sess:
                    return self.send(401, b'{"signin": true}', 'application/json')
                return self.send(200, json.dumps(host_now()).encode(), 'application/json')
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
                mark_seen(sess['email'], 'threats')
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
                ) + '</table></div>'
                return self.send(200, page('host-guard audit log', body, sess=sess))
            return self.send(404, page('Not found', '<div class="card"><p>Nothing here.</p></div>', sess=sess))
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
        if not self.under_base():
            return None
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
                token, msg = sign_in(con, self.ip(), email, f.get('code', ''), owner if 'hg_ask' in cookies else '',
                                     bind=self.binding())
                if not token:
                    if msg == BLOCKED:                    # blocked: 429 and when to try again, not a plain 401
                        return self.send(429, code_page(new_pre, email, err=msg), cookies=ck,
                                         extra={'Retry-After': str(int(float(C['LOCK_MIN']) * 60))})
                    return self.send(401, code_page(new_pre, email, err=msg), cookies=ck)
                old = get_session(con, cookies.get('hg_s'))
                if old:
                    con.execute('DELETE FROM sessions WHERE token_hash = ?', (old['hash'],))
                return self.send(303, cookies=[self.cookie('hg_s', token), self.cookie('hg_pre', '', 0),
                                               self.cookie('hg_ask', '', 0)], location='/')
            sess = get_session(con, cookies.get('hg_s'), bind=self.binding(), ip=self.ip())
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
    if C.get('BASE_PATH') and not BASE_RE.fullmatch(C['BASE_PATH'].rstrip('/')):
        raise SystemExit('BASE_PATH is one path segment such as /host-guard')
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
