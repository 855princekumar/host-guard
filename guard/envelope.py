"""host-guard 0.7: the security envelope (docs/ENVELOPE.md). Loaded by hostguard.py like shield.py:
every function takes the hostguard module as `hg` (its settings, mail, state and helpers).

Every part is off (or in observe mode) until an admin switches it on, so an upgrade changes
nothing that runs today:

    EVENTS=1      EdgeShell's security events, read from its spool folder (docs/EVENTS.md)
    LEDGER=1      every event from every source in a hash-chained daily file (docs/LEDGER.md);
                  on by itself when EVENTS, RULES or EDR is on
    RULES=1       correlation rules over the ledger, mailed with level and MITRE ATT&CK (docs/RULES.md)
    EGRESS=observe|enforce   outbound allowlist (nftables), port-scan counting (docs/EGRESS.md)
    EDR=1         behaviour checks: auditd rules when auditd is there, /proc checks always (docs/EDR.md)
    PRIV_SPLIT=1  untrusted input read by the unprivileged hostguard user (docs/PRIVILEGE-SPLIT.md)

    hostguard envelope [status]          the 1-minute job (host-guard-envelope.timer) / what is on
    hostguard events on|off|status       hostguard ledger verify [DAY] | status | seal
    hostguard egress observe|enforce [--now]|off|status|apply
    hostguard edr on|off|status          hostguard rules        hostguard split on|off|status

Nothing an event, a log line or a feed says is ever placed in a command line; only fixed actions
run (ban, hold, alert already exist; this module adds none that act on its own).
"""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shlex
import socket
import stat as st_
import subprocess
import sys
import time

GENESIS = '0' * 64
DAY_RX = re.compile(r'\d{4}-\d{2}-\d{2}')
LEDGER_NAME = re.compile(r'(\d{4}-\d{2}-\d{2})\.jsonl')

# ---------------------------------------------------------------- EdgeShell's security events
SPOOL_NAME = re.compile(r'[0-9a-f]{12}-[0-9a-f]{6}\.json')        # as EdgeShell 1.32.0 writes them (the intel shape)
COLLECT_NAME = re.compile(r'\d{10,16}-[0-9a-f]{16}\.jsonl')
SPOOL_FILES_MAX = 200                     # files a run reads
EVENT_BYTES_MAX = 4096                    # bytes a file may have
HASHED = re.compile(r'[A-Za-z0-9_=-]{6,128}')          # a keyed hash (EdgeShell: 32 hex digits), never a name
VALUE = re.compile(r'[A-Za-z0-9._:-]{1,64}')            # every other value EdgeShell sends
FIELDS = {
    'user': HASHED, 'target': HASHED,
    'method': VALUE, 'role': VALUE, 'token': VALUE, 'component': VALUE, 'version': VALUE,
    'node': VALUE, 'key': VALUE, 'id': VALUE,
}
# kind -> its fields besides at, kind, ip (ENVELOPE.md); `role` on a sign-in is optional (0.7 extension)
KINDS = {
    'login_ok': ('user', 'method', 'role'), 'login_fail': ('user', 'method'),
    'mfa_fail': ('user',), 'mfa_ok': ('user',),
    'role_change': ('user', 'target', 'role'), 'user_create': ('user', 'target', 'role'),
    'user_delete': ('user', 'target', 'role'), 'user_lock': ('user', 'target', 'role'),
    'token_create': ('user', 'token'), 'token_revoke': ('user', 'token'), 'token_new_ip': ('user', 'token'),
    'update_request': ('user', 'component', 'version'), 'approval': ('user', 'component', 'version'),
    'terminal_open': ('user', 'node'), 'node_command': ('user', 'node'),
    'settings_change': ('user', 'key'),
}
OPTIONAL = ('id', 'v')                    # an event id and a schema version: accepted, never required
EVENT_PAST_S, EVENT_FUTURE_S = 2 * 86400, 600


def on(hg, key):
    return str(hg.C.get(key, '0')).strip().lower() in ('1', 'on', 'yes', 'true')


def ledger_on(hg):
    return any(on(hg, k) for k in ('LEDGER', 'EVENTS', 'RULES', 'EDR', 'NODE_GUARD')) or egress_mode(hg) != 'off'


def anything_on(hg):
    return ledger_on(hg) or on(hg, 'PRIV_SPLIT')         # NODE_GUARD is in ledger_on


def event_time(value, t_now):
    """Epoch seconds from a number or an ISO 8601 time (UTC when it names no zone), or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            t = float(value)
        except (OverflowError, ValueError):            # a 400-digit number must not stop the batch
            return None
        if t != t or t in (float('inf'), float('-inf')):
            return None
        if t > 1e12:                                   # milliseconds
            t /= 1000.0
    elif isinstance(value, str) and len(value) <= 40:
        try:
            d = dt.datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
        except (ValueError, OverflowError):
            return None
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        t = d.timestamp()
    else:
        return None
    if not t_now - EVENT_PAST_S <= t <= t_now + EVENT_FUTURE_S:
        return None
    return t


def parse_event(obj, t_now):
    """One EdgeShell event checked against the contract. Returns (event, None) or (None, why).
    Unknown fields are left out (and counted by the caller), never passed on."""
    if not isinstance(obj, dict):
        return None, 'not an object'
    kind = obj.get('kind')
    if not isinstance(kind, str) or kind not in KINDS:
        return None, 'unknown kind'
    t = event_time(obj.get('at'), t_now)
    if t is None:
        return None, 'bad or stale time'
    ip = obj.get('ip')
    if ip in (None, ''):
        ip = ''
    elif isinstance(ip, str) and len(ip) <= 45 and '%' not in ip:   # a scope (%...) is free text: refused
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return None, 'bad address'
    else:
        return None, 'bad address'
    e = {'src': 'edgeshell', 'kind': kind, 'at': round(t, 3), 'ip': ip}
    for f in KINDS[kind] + OPTIONAL:
        if f not in obj or obj[f] in (None, ''):
            continue
        v = obj[f]
        if f == 'v':
            if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < 100:
                return None, 'bad field v'
        elif not isinstance(v, str) or not FIELDS[f].fullmatch(v):
            return None, f'bad field {f}'
        e[f] = v
    extra = set(obj) - {'at', 'kind', 'ip'} - set(KINDS[kind]) - set(OPTIONAL)
    if extra:
        e['_extra'] = len(extra)
    return e, None


def _read_one(dfd, name, uid, name_rx, max_bytes):
    """The bytes of one entry of the open folder: a small regular file of uid with the
    expected name, opened without following a link; None for anything else."""
    if not name_rx.fullmatch(name):
        return None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not st_.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > max_bytes or info.st_nlink != 1:
            return None
        return os.read(fd, max_bytes + 1)[:max_bytes + 1]
    finally:
        os.close(fd)


def read_folder(hg, folder, uid, name_rx, limit, max_bytes):
    """The pattern of intel_inbox() (0.6.0) for any one-way hand-off folder: opened once
    without following a link, it must be a 0700 folder of uid; at most `limit` entries are
    read, each through that descriptor, and every entry read is removed (a folder too, never
    followed). A .tmp file younger than 5 minutes is being written and is left for the next
    run. Returns (raws, counts); raws is None when there is no folder, False when it is refused."""
    counts = {'refused': 0, 'left': 0}
    try:
        dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None, counts
    raws = []
    try:
        info = os.fstat(dfd)
        if not st_.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            return False, counts
        names = sorted(os.listdir(dfd))
        done = 0
        for n in names:
            if n.endswith('.tmp'):              # EdgeShell writes .NAME.tmp, then renames it
                try:
                    if 0 <= time.time() - os.stat(n, dir_fd=dfd, follow_symlinks=False).st_mtime < 300:
                        continue                # being written: neither read nor counted
                except OSError:
                    continue
            if done >= limit:
                counts['left'] += 1
                continue
            done += 1
            raw = _read_one(dfd, n, uid, name_rx, max_bytes)
            hg._remove_in(dfd, n)
            if raw is None or len(raw) > max_bytes:
                counts['refused'] += 1
            else:
                raws.append(raw)
    finally:
        os.close(dfd)
    return raws, counts


def events_from_raws(raws, t_now, stats):
    out = []
    for raw in raws:
        try:
            obj = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            obj = None
        try:
            e, why = parse_event(obj, t_now)
        except (OverflowError, ValueError, TypeError, RecursionError):
            e, why = None, 'not readable'
        if e is None:
            stats['dropped'][why] = stats['dropped'].get(why, 0) + 1
            continue
        if e.pop('_extra', 0):
            stats['extra'] = stats.get('extra', 0) + 1
        out.append(e)
    return out


def spool_uid(hg):
    try:
        return int(hg.C['EVENTS_UID'])
    except (TypeError, ValueError):
        return None


def read_spool(hg, stats):
    """EdgeShell's events, straight from its spool (as root, or as the collector)."""
    uid = spool_uid(hg)
    if uid is None:
        stats['dropped']['EVENTS_UID is not a number'] = 1
        return []
    raws, counts = read_folder(hg, hg.C['EVENTS_SPOOL'], uid, SPOOL_NAME, SPOOL_FILES_MAX, EVENT_BYTES_MAX)
    if raws is False:
        stats['refused_folder'] = f'{hg.C["EVENTS_SPOOL"]} is not the 0700 folder of uid {uid}; nothing read'
        return []
    if raws is None:
        return []
    if counts['refused']:
        stats['dropped']['not a small regular file of EdgeShell with the expected name'] = counts['refused']
    stats['left'] = counts['left']
    return events_from_raws(raws, time.time(), stats)


def collect_dir(hg):
    return hg.C['COLLECT_DIR']


def events_collect(hg):
    """`hostguard events-collect`, as the unprivileged hostguard user (host-guard-events.service,
    sandboxed, no network): reads the spool, checks every event, and leaves the good ones as one
    JSON-lines file in its own folder for root's ledger. It can write nowhere else."""
    if not on(hg, 'EVENTS'):
        print('events-collect: EVENTS is off')
        return 0
    stats = {'dropped': {}}
    events = read_spool(hg, stats)
    out = os.path.join(collect_dir(hg), 'events')
    os.makedirs(out, mode=0o700, exist_ok=True)
    if events:
        name = f'{int(time.time() * 1000)}-{os.urandom(8).hex()}.jsonl'
        fd = os.open(os.path.join(out, name + '.tmp'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            for e in events:
                f.write(json.dumps(e, sort_keys=True, separators=(',', ':')) + '\n')
        os.replace(os.path.join(out, name + '.tmp'), os.path.join(out, name))
    print(f'events-collect: {len(events)} event(s), dropped {json.dumps(stats["dropped"])}'
          + (f'; {stats["refused_folder"]}' if stats.get('refused_folder') else ''))   # in the journal
    return 0


def read_collected(hg, stats):
    """What the collector left (PRIV_SPLIT=1): root reads its folder with the same strict
    rules (0700 folder of hostguard, small regular files of hostguard) and checks every event
    again: a taken-over collector can only hand over events that pass the contract."""
    import pwd
    try:
        uid = pwd.getpwnam(hg.C['SPLIT_USER']).pw_uid
    except (KeyError, ImportError):
        stats['refused_folder'] = f'no user {hg.C["SPLIT_USER"]}'
        return []
    folder = os.path.join(collect_dir(hg), 'events')
    raws, counts = read_folder(hg, folder, uid, COLLECT_NAME, 50, 1024 * 1024)
    if raws is False:
        stats['refused_folder'] = f'{folder} is not the 0700 folder of {hg.C["SPLIT_USER"]}; nothing read'
        return []
    if not raws:
        return []
    lines = [x for raw in raws for x in raw.split(b'\n') if x.strip()][:SPOOL_FILES_MAX * 50]
    return events_from_raws(lines, time.time(), stats)


def events_step(hg, env):
    """Bring EdgeShell's new events into the ledger."""
    if not on(hg, 'EVENTS'):
        return []
    stats = {'dropped': {}}
    if on(hg, 'PRIV_SPLIT') and os.geteuid() == 0:
        rc, text = hg.sh('systemctl start host-guard-events.service', 60)
        if rc != 0:
            stats['collector'] = text[:160]
        events = read_collected(hg, stats)
    else:
        events = read_spool(hg, stats)
    ev = env.setdefault('events', {})
    ev['at'] = time.time()
    ev['read'] = ev.get('read', 0) + len(events)
    dropped = ev.setdefault('dropped', {})
    for k, n in stats['dropped'].items():
        dropped[k] = dropped.get(k, 0) + n
    for k in ('refused_folder', 'collector', 'left', 'extra'):
        if stats.get(k):
            ev[k] = stats[k]
        else:
            ev.pop(k, None)
    return events


def events_cmd(hg, args):
    sub = args[0] if args else 'status'
    if sub == 'on':
        uid = spool_uid(hg)
        if uid is None:
            print('EVENTS_UID must be the number of EdgeShell\'s user')
            return 2
        spool = hg.C['EVENTS_SPOOL']
        parent = os.path.dirname(spool.rstrip('/'))
        os.makedirs(parent, mode=0o755, exist_ok=True)
        if os.path.islink(spool):
            print(f'{spool} is a link: remove it first')
            return 2
        os.makedirs(spool, mode=0o700, exist_ok=True)
        os.chown(spool, uid, uid)
        os.chmod(spool, 0o700)
        hg.set_conf('EVENTS', '1')
        print(f'EdgeShell\'s security events on: {spool} (0700, uid {uid}). EdgeShell writes there once it sees the folder.')
        return 0
    if sub == 'off':
        hg.set_conf('EVENTS', '0')
        spool = hg.C['EVENTS_SPOOL']
        try:
            dfd = os.open(spool, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            dfd = None
        if dfd is not None:
            try:
                for n in os.listdir(dfd):
                    hg._remove_in(dfd, n)
            finally:
                os.close(dfd)
            try:
                os.rmdir(spool)
            except OSError:
                pass
        print('EdgeShell\'s security events off; the spool folder is gone, so EdgeShell stops writing.')
        return 0
    env = hg.load('envelope.json')
    print(json.dumps({'EVENTS': hg.C['EVENTS'], 'spool': hg.C['EVENTS_SPOOL'], 'uid': hg.C['EVENTS_UID'],
                      **env.get('events', {})}, indent=1, default=str))
    return 0


# ---------------------------------------------------------------- the ledger
def ledger_dir(hg):
    return os.path.join(hg.C['STATE_DIR'], 'ledger')


def utc_day(t=None):
    return time.strftime('%Y-%m-%d', time.gmtime(time.time() if t is None else t))


def ledger_days(hg):
    try:
        names = os.listdir(ledger_dir(hg))
    except OSError:
        return []
    return sorted(m.group(1) for m in map(LEDGER_NAME.fullmatch, names) if m)


def _last_line(p):
    try:
        with open(p, 'rb') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            if size == 0:
                return None
            back = min(size, 65536)
            f.seek(size - back)
            tail = f.read(back).rstrip(b'\n')
    except OSError:
        return None
    return tail.rsplit(b'\n', 1)[-1] if tail else None


def line_hash(raw):
    return hashlib.sha256(raw if isinstance(raw, bytes) else raw.encode('utf-8')).hexdigest()


def _clean(v, depth=0):
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, (list, tuple)) and depth < 2:
        return [_clean(x, depth + 1) for x in list(v)[:20]]
    if isinstance(v, dict) and depth < 2:
        return {str(k)[:40]: _clean(x, depth + 1) for k, x in list(v.items())[:20]}
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(v))[:300]


class _Lock:
    def __init__(self, p):
        self.p = p

    def __enter__(self):
        self.f = open(self.p, 'w')
        try:
            import fcntl
            fcntl.flock(self.f, fcntl.LOCK_EX)
        except ImportError:
            pass
        return self

    def __exit__(self, *a):
        self.f.close()


def append(hg, events):
    """Add events to today's ledger file (UTC), each line carrying the SHA-256 of the line
    before it (across days too). Returns the number written."""
    if not events:
        return 0
    d = ledger_dir(hg)
    os.makedirs(d, mode=0o700, exist_ok=True)
    with _Lock(os.path.join(d, '.lock')):
        day = utc_day()
        p = os.path.join(d, f'{day}.jsonl')
        last = _last_line(p)
        if last is None:
            earlier = [x for x in ledger_days(hg) if x < day]
            prev_raw = _last_line(os.path.join(d, f'{earlier[-1]}.jsonl')) if earlier else None
            prev, seq = (line_hash(prev_raw) if prev_raw else GENESIS), 0
        else:
            prev = line_hash(last)
            try:
                seq = int(json.loads(last).get('seq', 0))
            except (ValueError, AttributeError):
                seq = 0
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            for e in events:
                seq += 1
                rec = {k: _clean(v) for k, v in e.items() if k not in ('seq', 'prev', 'logged')}
                rec.update(seq=seq, prev=prev, logged=round(time.time(), 3))
                rec.setdefault('at', rec['logged'])
                raw = json.dumps(rec, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
                f.write(raw + '\n')
                prev = line_hash(raw)
    return len(events)


def record(hg, src, kind, **fields):
    """One event from host-guard itself (a mail, an action, a finding), when the ledger is on.
    Never raises: the ledger must not stop an alert."""
    try:
        if ledger_on(hg):
            append(hg, [{'src': src, 'kind': kind, 'at': time.time(), **fields}])
    except Exception as e:
        print(f'ledger: not written ({e})', file=sys.stderr)


def seals(hg):
    try:
        with open(os.path.join(ledger_dir(hg), 'seals.json'), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_seals(hg, data):
    p = os.path.join(ledger_dir(hg), 'seals.json')
    tmp = p + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(data, f, sort_keys=True, indent=0)
    os.replace(tmp, p)


def verify(hg, day):
    """Check one day's chain. Returns (ok, lines, final hash, message)."""
    d = ledger_dir(hg)
    p = os.path.join(d, f'{day}.jsonl')
    if not os.path.exists(p):
        return False, 0, '', f'no ledger for {day}'
    earlier = [x for x in ledger_days(hg) if x < day]
    if earlier:
        raw = _last_line(os.path.join(d, f'{earlier[-1]}.jsonl'))
        expect = line_hash(raw) if raw else GENESIS
        anchor = f'the end of {earlier[-1]}'
    else:
        expect, anchor = None, 'the first line (no earlier day kept)'
    n = 0
    with open(p, 'rb') as f:
        for n, raw in enumerate(f, 1):
            raw = raw.rstrip(b'\n')
            try:
                rec = json.loads(raw)
            except ValueError:
                return False, n, '', f'{day} line {n}: not JSON (changed or cut)'
            if not isinstance(rec, dict):
                return False, n, '', f'{day} line {n}: not a record'
            if expect is not None and rec.get('prev') != expect:
                where = anchor if n == 1 else f'line {n - 1}'
                return False, n, '', (f'{day} line {n}: the chain is broken (its hash of {where} does not match: '
                                      'a line was changed, removed or added)')
            if rec.get('seq') != n:
                return False, n, '', f'{day} line {n}: numbered {rec.get("seq")} (a line was removed or added)'
            expect = line_hash(raw)
    final = expect or ''
    sealed = seals(hg).get(day)
    if sealed and (sealed.get('hash') != final or sealed.get('lines') != n):
        return False, n, final, (f'{day}: the chain is whole, but it does not end as sealed '
                                 f'({sealed.get("lines")} lines, {str(sealed.get("hash"))[:16]}...): '
                                 'lines at the end were changed or removed')
    return True, n, final, f'{day}: {n} line(s), chain whole' + (', matches its seal' if sealed else ' (not sealed yet)')


def seal_step(hg, env):
    """At the first run after midnight UTC: seal every earlier day (its final hash, kept in
    seals.json and mailed in the daily report) and copy it to the off-site store under the
    backup prefix. Retries a copy that failed. Removes days older than LEDGER_KEEP_DAYS."""
    today = utc_day()
    s = seals(hg)
    changed = False
    for day in ledger_days(hg):
        if day >= today:
            continue
        if day not in s:
            ok, n, final, msg = verify(hg, day)
            s[day] = {'hash': final, 'lines': n, 'at': time.time(), 'chain_ok': ok, 'remote': ''}
            if not ok:
                s[day]['problem'] = msg
                hg.mail(f'Ledger of {day} is broken', msg + '\n\nCheck: sudo hostguard ledger verify ' + day,
                        level='critical', category='Intrusion')
            changed = True
        entry = s[day]
        if not entry.get('remote') and entry.get('tries', 0) < 5 and hg.remote_kind():
            entry['tries'] = entry.get('tries', 0) + 1
            try:
                with open(os.path.join(ledger_dir(hg), f'{day}.jsonl'), 'rb') as f:
                    body = f.read()
                digest = hashlib.sha256(body).hexdigest()
                code, headers, resp = hg.remote('PUT', f'ledger/{day}.jsonl', body, digest)
                entry['remote'] = hg.remote_kind() if 200 <= code < 300 else ''
                if not entry['remote']:
                    entry['remote_error'] = f'HTTP {code}: {resp[:120].decode("utf-8", "replace")}'
            except Exception as e:
                entry['remote_error'] = str(e)[:160]
            changed = True
    keep = int(hg.C['LEDGER_KEEP_DAYS'] or 90)
    cut = str(dt.date.fromisoformat(today) - dt.timedelta(days=keep))
    for day in ledger_days(hg):
        if day < cut:
            try:
                os.remove(os.path.join(ledger_dir(hg), f'{day}.jsonl'))
            except OSError:
                pass
            if day in s:
                del s[day]
                changed = True
    if changed:
        os.makedirs(ledger_dir(hg), mode=0o700, exist_ok=True)
        _save_seals(hg, s)


def missing_days(hg):
    """Sealed days whose file is gone although they are still inside LEDGER_KEEP_DAYS."""
    keep = int(hg.C['LEDGER_KEEP_DAYS'] or 90)
    cut = str(dt.date.fromisoformat(utc_day()) - dt.timedelta(days=keep))
    have = set(ledger_days(hg))
    return sorted(d for d in seals(hg) if DAY_RX.fullmatch(d) and d >= cut and d not in have)


def ledger_cmd(hg, args):
    sub = args[0] if args else 'status'
    if sub == 'verify':
        if len(args) > 1 and not DAY_RX.fullmatch(args[1]):
            print('ledger verify YYYY-MM-DD')
            return 2
        days = [args[1]] if len(args) > 1 else ledger_days(hg)
        missing = missing_days(hg) if len(args) == 1 else []
        for day in missing:
            print(f'BROKEN {day}: sealed, but its file is gone (deleted before its {hg.C["LEDGER_KEEP_DAYS"]} days were up)')
        if missing and not days:
            return 1
        if not days:
            print('no ledger yet (LEDGER=1, EVENTS=1, RULES=1 or EDR=1 starts it)')
            return 1
        bad = 0
        for day in days:
            ok, _, final, msg = verify(hg, day)
            print(('ok    ' if ok else 'BROKEN ') + msg + (f'\n      final hash {final}' if ok and final else ''))
            bad += not ok
        return 1 if bad or missing else 0
    if sub == 'seal':
        seal_step(hg, {})
        print(json.dumps(seals(hg), indent=1, sort_keys=True))
        return 0
    days = ledger_days(hg)
    s = seals(hg)
    print(f'ledger: {"on" if ledger_on(hg) else "off"}, {len(days)} day(s) kept in {ledger_dir(hg)}'
          + (f' ({days[0]} to {days[-1]})' if days else ''))
    for day in days[-7:]:
        x = s.get(day)
        print(f'  {day}  ' + (f'sealed {x["hash"][:16]}... {x["lines"]} lines, off-site: {x.get("remote") or "no"}' if x else 'open'))
    return 0


def ledger_lines(hg, day, start):
    """(lines read, events) of one day's file from line `start` on."""
    p = os.path.join(ledger_dir(hg), f'{day}.jsonl')
    out, n = [], 0
    try:
        with open(p, 'rb') as f:
            for n, raw in enumerate(f, 1):
                if n <= start:
                    continue
                try:
                    rec = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except OSError:
        return start, []
    return max(n, start), out


def ledger_from(hg, day, line, off):
    """Like ledger_lines, from a byte offset the last run ended at (no re-reading of the day).
    Returns (line, offset, events)."""
    p = os.path.join(ledger_dir(hg), f'{day}.jsonl')
    out = []
    try:
        with open(p, 'rb') as f:
            if off:
                f.seek(off)
            else:
                for _ in range(line):
                    f.readline()
            while True:
                raw = f.readline()
                if not raw.endswith(b'\n'):
                    break
                line += 1
                off = f.tell()
                try:
                    rec = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
            off = off or f.tell()
    except OSError:
        return line, off, []
    return line, off, out


# ---------------------------------------------------------------- log sources
def tail(hg, env, p, limit=4 * 1024 * 1024):
    """New complete lines of a log since the last run (the first run starts at the end, so
    switching on never replays old history). Follows rotation by inode and size."""
    tails = env.setdefault('tails', {})
    try:
        info = os.stat(p)
    except OSError:
        return []
    mark = tails.get(p)
    if mark is None:
        tails[p] = {'ino': info.st_ino, 'pos': info.st_size}
        return []
    pos = mark['pos'] if mark.get('ino') == info.st_ino and info.st_size >= mark.get('pos', 0) else 0
    try:
        with open(p, 'rb') as f:
            f.seek(pos)
            chunk = f.read(limit)
    except OSError:
        return []
    end = chunk.rfind(b'\n')
    if end < 0:
        # a line longer than the limit is skipped, so the log never goes blind behind it
        tails[p] = {'ino': info.st_ino, 'pos': pos + (len(chunk) if len(chunk) >= limit else 0)}
        return []
    tails[p] = {'ino': info.st_ino, 'pos': pos + end + 1}
    return chunk[:end].decode('utf-8', 'replace').splitlines()


LOG_EVENTS_MAX = 5000                     # ledger lines from the logs a run, at most
LOCAL_USER = re.compile(r'[A-Za-z0-9._-]{1,32}')
# anchored to sshd's own message (a journal line starts with it; a syslog line has "sshd[PID]: " in
# front) and to its end, so a user name an attacker chose cannot carry a whole forged message
SSH_HEAD = r'(?:^|\bsshd(?:-session)?\[\d+\]: )'
SSH_OK = re.compile(SSH_HEAD + r'Accepted (\w+) for (\S+) from (\S+) port \d+ ssh2(?:: [A-Z0-9-]+ SHA256:[A-Za-z0-9+/=]+)?$')
SSH_FAIL = re.compile(SSH_HEAD + r'(?:Failed \w+ for (?:invalid user )?(\S+)|Invalid user (\S*)) from (\S+) port \d+(?: ssh2)?$')
BAN = re.compile(r'\[([A-Za-z0-9_.-]{1,40})\]\s+Ban\s+(\S+)')
WEB_LINE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]{1,40}\] "[^"]{0,2000}" (\d{3}) ')
# mosquitto: "TIME: New connection from ADDR:PORT on port N." and "TIME: Client ID disconnected, not
# authorised." (a client id is the client's own text, so both are anchored at both ends)
MQTT_NEW = re.compile(r'^\S+: New connection from ([0-9A-Fa-f:.]+):\d+ on port \d+\.$')
MQTT_BAD = re.compile(r'^\S+: Client .{0,256} disconnected, not authori[sz]ed\.$')


def _ip(text):
    """One plain IPv4 or IPv6 address, or ''. A scoped IPv6 address (fe80::1%...) is refused:
    ipaddress keeps any text after the %."""
    if not isinstance(text, str) or '%' in text or len(text) > 47:
        return ''
    try:
        return str(ipaddress.ip_address(text.strip('[]')))
    except ValueError:
        return ''


def parse_ssh(lines, t):
    out, fails = [], {}
    for line in lines:
        line = line.rstrip()
        m = SSH_OK.search(line)
        if m and _ip(m.group(3)):
            user = m.group(2) if LOCAL_USER.fullmatch(m.group(2)) else '?'
            out.append({'src': 'sshd', 'kind': 'login_ok', 'at': t, 'ip': _ip(m.group(3)), 'user': user, 'method': m.group(1)[:24]})
            continue
        m = SSH_FAIL.search(line)
        if m and _ip(m.group(3)):
            ip = _ip(m.group(3))
            user = m.group(1) or m.group(2) or ''
            f = fails.setdefault(ip, {'src': 'sshd', 'kind': 'login_fail', 'at': t, 'ip': ip, 'count': 0, 'users': []})
            f['count'] += 1
            u = user if LOCAL_USER.fullmatch(user) else '?'
            if u not in f['users'] and len(f['users']) < 10:
                f['users'].append(u)
    for f in fails.values():                     # one event per address and run, however many lines
        f['user'] = f['users'][0] if len(f['users']) == 1 else '*'
    return out + list(fails.values())


def parse_fail2ban(lines, t):
    out = []
    for line in lines:
        m = BAN.search(line)
        if m and _ip(m.group(2)):
            out.append({'src': 'fail2ban', 'kind': 'ban', 'at': t, 'ip': _ip(m.group(2)), 'jail': m.group(1)})
    return out


def parse_web(lines, t):
    per = {}
    for line in lines:
        m = WEB_LINE.match(line)
        if m and m.group(2) in ('401', '403', '429', '444') and _ip(m.group(1)):
            per[_ip(m.group(1))] = per.get(_ip(m.group(1)), 0) + 1
    return [{'src': 'nginx', 'kind': 'web_denied', 'at': t, 'ip': ip, 'count': n} for ip, n in sorted(per.items())]


def parse_mqtt(lines, t):
    out, last = [], ''
    for line in lines:
        line = line.rstrip()
        m = MQTT_NEW.match(line)
        if m:
            last = _ip(m.group(1))
            continue
        if MQTT_BAD.match(line):
            out.append({'src': 'mqtt', 'kind': 'auth_fail', 'at': t, 'ip': last})
    return out


def ssh_lines(hg, env):
    p = hg.C['SSH_LOG'] or ('/var/log/auth.log' if os.path.exists('/var/log/auth.log') else '')
    if p and p != 'journal':
        return tail(hg, env, p)
    cur = env.get('ssh_cursor', '')
    cmd = 'journalctl -u ssh -u sshd -o cat --show-cursor --no-pager ' + (
        f'--after-cursor={shlex.quote(cur)}' if cur else '--since=-2min')
    rc, text = hg.sh(cmd, 30)
    if rc != 0:
        return []
    lines = text.splitlines()
    if lines and lines[-1].startswith('-- cursor: '):
        env['ssh_cursor'] = lines.pop()[len('-- cursor: '):].strip()[:300]
    return lines


def logs_step(hg, env):
    t = time.time()
    out = parse_ssh(ssh_lines(hg, env), t)
    if hg.C['FAIL2BAN_LOG']:
        out += parse_fail2ban(tail(hg, env, hg.C['FAIL2BAN_LOG']), t)
    if hg.C['NGINX_LOG']:
        out += parse_web(tail(hg, env, hg.C['NGINX_LOG']), t)
    if hg.C['MQTT_LOG']:
        out += parse_mqtt(tail(hg, env, hg.C['MQTT_LOG']), t)
    if on(hg, 'EDR'):
        out += parse_audit(tail(hg, env, hg.C['AUDIT_LOG']), t)
    if len(out) > LOG_EVENTS_MAX:                # a flood of log lines must not flood the ledger
        env['logs_cut'] = env.get('logs_cut', 0) + len(out) - LOG_EVENTS_MAX
        out = out[:LOG_EVENTS_MAX]
    return out


# ---------------------------------------------------------------- behaviour checks (EDR-lite)
AUDIT_RULES_FILE = '/etc/audit/rules.d/host-guard.rules'
SHELLS = ('bash', 'sh', 'dash', 'zsh', 'ash', 'ksh', 'mksh', 'fish', 'busybox')
KTHREAD = re.compile(r'^(kworker|ksoftirqd|kthreadd|kswapd|migration/|rcu_|watchdog/|jbd2/|kcompactd|khugepaged|'
                     r'kdevtmpfs|kauditd|irq/|scsi_|kblockd|cpuhp/|oom_reaper|writeback|kintegrityd|ksmd|kthrotld|'
                     r'netns|kstrp|ipv6_addrconf|mm_percpu_wq|khungtaskd|kpsmoused|ttm_swap|card\d|edac-)')
AUDIT_FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')
AUDIT_KEYS = {'hg_exec_tmp': 'exec_tmp', 'hg_svc_shell': 'service_shell', 'hg_ptrace': 'ptrace', 'hg_listen': 'listen'}


def audit_rules(machine=None):
    """The auditd rule set (fixed text; nothing in it comes from a setting or a log)."""
    machine = machine or os.uname().machine
    arches = ['b64', 'b32'] if machine in ('x86_64', 'aarch64') else ['b64' if machine.endswith('64') else 'b32']
    shells = sorted({os.path.realpath(p) for p in ('/bin/sh', '/bin/bash', '/bin/dash', '/usr/bin/zsh') if os.path.exists(p)}
                    or {'/usr/bin/bash', '/usr/bin/dash'})
    lines = ['## host-guard EDR-lite (docs/EDR.md). Remove with: sudo hostguard edr off',
             '-w /tmp -p x -k hg_exec_tmp', '-w /var/tmp -p x -k hg_exec_tmp', '-w /dev/shm -p x -k hg_exec_tmp']
    for a in arches:
        for sh_ in shells:
            lines.append(f'-a always,exit -F arch={a} -S execve -F euid>=1 -F euid<1000 -F exe={sh_} -k hg_svc_shell')
        lines.append(f'-a always,exit -F arch={a} -S ptrace -F a0=0x10 -k hg_ptrace')
        lines.append(f'-a always,exit -F arch={a} -S ptrace -F a0=0x4206 -k hg_ptrace')
        lines.append(f'-a always,exit -F arch={a} -S listen -F success=1 -k hg_listen')
    return '\n'.join(lines) + '\n'


def _audit_value(v):
    if v.startswith('"'):
        return v.strip('"')
    if re.fullmatch(r'(?:[0-9A-F]{2}){1,256}', v):           # auditd writes odd names as hex
        try:
            return bytes.fromhex(v).decode('utf-8', 'replace')
        except ValueError:
            return v
    return v


def parse_audit(lines, t):
    out = []
    for line in lines:
        if not line.startswith('type=SYSCALL') or 'key="hg_' not in line:
            continue
        f = {k: (_audit_value(v) if k in ('comm', 'exe') else v.strip('"')) for k, v in AUDIT_FIELD.findall(line[:4000])}
        kind = AUDIT_KEYS.get(f.get('key', ''))
        if not kind:
            continue
        e = {'src': 'edr', 'kind': kind, 'at': t, 'via': 'auditd', 'exe': f.get('exe', '')[:200],
             'comm': f.get('comm', '')[:32], 'uid': f.get('euid', f.get('uid', ''))[:10], 'pid': f.get('pid', '')[:10]}
        if kind == 'ptrace':
            e['target_pid'] = str(int(f.get('a1', '0'), 16)) if re.fullmatch(r'[0-9a-f]{1,8}', f.get('a1', '')) else ''
        out.append(e)
    return out


def auditd_present():
    return bool(_which('auditctl')) and os.path.isdir('/etc/audit/rules.d')


def _which(name):
    import shutil
    return shutil.which(name)


def edr_cmd(hg, args):
    sub = args[0] if args else 'status'
    if sub == 'on':
        hg.set_conf('EDR', '1')
        if auditd_present():
            hg._write_private(AUDIT_RULES_FILE, audit_rules(), 0o640)
            rc, text = hg.sh('augenrules --load', 60)
            print('auditd rules loaded' if rc == 0 else f'auditd rules written, not loaded: {text[:200]}')
        else:
            print('auditd is not installed: the /proc checks run at every watch (apt install auditd adds the rest)')
        print('EDR on.')
        return 0
    if sub == 'off':
        hg.set_conf('EDR', '0')
        if os.path.exists(AUDIT_RULES_FILE):
            os.remove(AUDIT_RULES_FILE)
            hg.sh('augenrules --load', 60)
        print('EDR off; host-guard\'s auditd rules removed.')
        return 0
    print(json.dumps({'EDR': hg.C['EDR'], 'auditd': auditd_present(), 'rules_file': os.path.exists(AUDIT_RULES_FILE),
                      'audit_log': hg.C['AUDIT_LOG']}, indent=1))
    return 0


def _status_ids(text):
    uid = tracer = ppid = None
    for line in text.splitlines():
        if line.startswith('Uid:'):
            parts = line.split()
            uid = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None          # effective
        elif line.startswith('TracerPid:'):
            tracer = int(line.split()[1]) if line.split()[1:] and line.split()[1].isdigit() else 0
        elif line.startswith('PPid:'):
            ppid = int(line.split()[1]) if line.split()[1:] and line.split()[1].isdigit() else 0
    return uid, tracer, ppid


def listening(hg):
    """{'tcp/22', 'udp/53', ...}: what listens on this host (ss), or None when ss is missing."""
    rc, text = hg.sh('ss -Hltun 2>/dev/null', 20)
    if rc != 0:
        return None
    ports = set()
    for row in text.splitlines():
        cols = row.split()
        if len(cols) >= 5 and cols[0] in ('tcp', 'udp'):
            port = cols[4].rsplit(':', 1)[-1]
            if port.isdigit():
                ports.add(f'{cols[0]}/{port}')
    return ports


def edr_watch(hg, s, critical, alerts):
    """The /proc behaviour checks, at every `hostguard watch` (EDR=1), with or without auditd:
    a program named like a kernel thread (kernel threads have no program file): killed and
    kept, like a miner (the renamed-miner gap); a shell of a service user (uid 1 to 999) on
    the host; a process traced by another; a new listening port. Each goes into the ledger."""
    proc = hg.PROC
    events, t = [], time.time()
    seen = s.setdefault('edr_seen', {})
    host_ns = _readlink(f'{proc}/1/ns/mnt')
    qdir = hg.path('quarantine')
    os.makedirs(qdir, exist_ok=True)
    for pid in filter(str.isdigit, os.listdir(proc)):
        try:
            with open(f'{proc}/{pid}/comm', encoding='utf-8', errors='replace') as f:
                comm = f.read().strip()
            with open(f'{proc}/{pid}/status', encoding='utf-8', errors='replace') as f:
                uid, tracer, _ = _status_ids(f.read())
        except OSError:
            continue
        exe = _readlink(f'{proc}/{pid}/exe')
        if exe and KTHREAD.match(comm):
            try:
                fi = os.stat(f'{proc}/{pid}/exe')
                k = f'kthread:{fi.st_dev}:{fi.st_ino}:{fi.st_size}:{int(fi.st_mtime)}'
            except OSError:
                k = f'kthread:{exe}'
            hg.sh(f'kill -9 {int(pid)}')
            if k in seen and t - seen[k] < 86400:     # the same program again: killed, not copied or mailed again
                events.append({'src': 'edr', 'kind': 'kthread_imitation', 'at': t, 'via': 'proc', 'exe': exe,
                               'comm': comm, 'pid': pid, 'uid': str(uid), 'again': True})
                continue
            seen[k] = t
            name = f'{pid}-{os.path.basename(exe).replace(" (deleted)", "")}'
            q = (hg.quarantine_copy(f'{proc}/{pid}/exe', os.path.join(qdir, name)) if _folder_bytes(qdir) < QUARANTINE_TOTAL
                 else f'not kept: the quarantine folder holds {QUARANTINE_TOTAL >> 20} MiB already')
            critical.append(f'A program named like a kernel thread was killed: pid {pid} "{comm}" runs from {exe} '
                            f'(kernel threads have no program file)\n  copy kept: {q}')
            events.append({'src': 'edr', 'kind': 'kthread_imitation', 'at': t, 'via': 'proc', 'exe': exe, 'comm': comm,
                           'pid': pid, 'uid': str(uid)})
            continue
        # another user's program file and namespaces need CAP_SYS_PTRACE to read (a container's root
        # lacks it): then the process name and the cgroup stand in for them
        shell = os.path.basename(exe) if exe else comm
        if uid is not None and 1 <= uid < 1000 and shell in SHELLS and _on_host(proc, pid, host_ns):
            k = f'shell:{pid}:{uid}'
            if k not in seen:
                seen[k] = t
                events.append({'src': 'edr', 'kind': 'service_shell', 'at': t, 'via': 'proc', 'exe': exe or comm,
                               'comm': comm, 'pid': pid, 'uid': str(uid)})
        if tracer:
            k = f'trace:{pid}:{tracer}'
            if k not in seen:
                seen[k] = t
                tcomm = ''
                try:
                    with open(f'{proc}/{tracer}/comm', encoding='utf-8', errors='replace') as f:
                        tcomm = f.read().strip()
                except OSError:
                    pass
                events.append({'src': 'edr', 'kind': 'ptrace', 'at': t, 'via': 'proc', 'exe': exe, 'comm': comm,
                               'pid': pid, 'tracer_pid': str(tracer), 'tracer': tcomm})
    for k in [k for k, v in seen.items() if t - v > 7 * 86400]:
        del seen[k]
    ports = listening(hg)
    if ports is not None:
        known = s.get('edr_ports')
        if known is not None:
            for p in sorted(ports - set(known)):
                events.append({'src': 'edr', 'kind': 'listen_new', 'at': t, 'via': 'proc', 'port': p})
        s['edr_ports'] = sorted(ports | set(known or []))[-500:]
    if events:
        try:
            append(hg, events)
        except Exception as e:
            alerts.append(f'host-guard could not write its ledger: {e}')
    return events


QUARANTINE_TOTAL = 512 * 1024 * 1024
CONTAINER_CGROUP = re.compile(r'docker|containerd|kubepods|libpod|lxc|machine\.slice')


def _on_host(proc, pid, host_ns):
    """Is the process in the host's mount namespace (not inside a container)?"""
    ns = _readlink(f'{proc}/{pid}/ns/mnt')
    if ns and host_ns:
        return ns == host_ns
    try:
        with open(f'{proc}/{pid}/cgroup', encoding='utf-8', errors='replace') as f:
            return not CONTAINER_CGROUP.search(f.read(4096))
    except OSError:
        return False


def _folder_bytes(d):
    total = 0
    try:
        with os.scandir(d) as it:
            for e in it:
                try:
                    total += e.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _readlink(p):
    try:
        return os.readlink(p)
    except OSError:
        return ''


# ---------------------------------------------------------------- outbound blocking and port scans
TABLE = 'host_guard'
DEFAULT_ALLOW = (
    # Docker Hub, GitHub, PyPI, Ubuntu and Debian services, the VPN's control plane, cloud metadata
    'registry-1.docker.io auth.docker.io index.docker.io production.cloudflare.docker.com '
    'github.com api.github.com codeload.github.com objects.githubusercontent.com raw.githubusercontent.com '
    'ghcr.io pkg-containers.githubusercontent.com pypi.org files.pythonhosted.org '
    'security.ubuntu.com archive.ubuntu.com ntp.ubuntu.com api.snapcraft.io deb.debian.org security.debian.org '
    'controlplane.tailscale.com login.tailscale.com log.tailscale.io 169.254.169.254 100.64.0.0/10 fd7a:115c:a1e0::/48')
URL_KEYS = ('KEV_URL', 'USN_URL', 'OSV_URL', 'OSV_VULN_URL', 'NVD_URL', 'EPSS_URL', 'EOL_URL', 'PRICES_URL',
            'EDGESHELL_URL', 'S3_ENDPOINT', 'READER')
HOST_RX = re.compile(r'[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}')
ANY_PORT = re.compile(r'(tcp|udp)/(\d{1,5})')


def egress_mode(hg):
    m = str(hg.C.get('EGRESS', 'off')).strip().lower()
    return m if m in ('observe', 'enforce') else 'off'


def _hosts_of_urls(hg):
    out = set()
    for k in URL_KEYS:
        v = hg.C.get(k) or ''
        host = re.sub(r'^[a-z]+://', '', v).split('/')[0].split(':')[0]
        if host:
            out.add(host)
    if hg.C.get('S3_BUCKET') and not hg.C.get('S3_ENDPOINT'):
        region = hg.C.get('AWS_REGION') or 'us-east-1'
        out.update({f's3.{region}.amazonaws.com', f'{hg.C["S3_BUCKET"]}.s3.{region}.amazonaws.com'})
    for k in ('IMAP_HOST',):
        if hg.C.get(k) and on(hg, 'REPLY_ACTIONS'):
            out.add(hg.C[k])
    try:
        smtp = hg.smtp_settings().get('host')
        if smtp:
            out.add(smtp)
    except Exception:
        pass
    return out


def apt_hosts():
    import glob
    out = set()
    for p in ['/etc/apt/sources.list'] + glob.glob('/etc/apt/sources.list.d/*'):
        try:
            with open(p, encoding='utf-8', errors='replace') as f:
                text = f.read(200000)
        except OSError:
            continue
        out.update(re.findall(r'https?://([A-Za-z0-9.-]+)', text))
    return out


def resolvers():
    out = set()
    try:
        with open('/etc/resolv.conf', encoding='utf-8') as f:
            out.update(m for m in re.findall(r'^\s*nameserver\s+(\S+)', f.read(), re.M))
    except OSError:
        pass
    try:
        with open('/run/systemd/resolve/resolv.conf', encoding='utf-8') as f:
            out.update(re.findall(r'^\s*nameserver\s+(\S+)', f.read(), re.M))
    except OSError:
        pass
    return {x for x in out if _ip(x)}


def allow_entries(hg):
    """Everything the allowlist names: addresses and networks as they are, host names to resolve."""
    words = set(DEFAULT_ALLOW.split()) | set((hg.C.get('EGRESS_ALLOW') or '').replace(',', ' ').split())
    words |= _hosts_of_urls(hg) | apt_hosts() | resolvers()
    nets, names = set(), set()
    for w in words:
        if '%' in w:
            continue
        try:
            nets.add(str(ipaddress.ip_network(w, strict=False)))
        except ValueError:
            if HOST_RX.fullmatch(w) and len(w) <= 253:
                names.add(w.lower())
    return nets, names


def resolve(names, cache, t, ttl=3600):
    """Host names to addresses, kept for an hour; a name that does not resolve keeps its old addresses."""
    for n in sorted(names):
        c = cache.get(n)
        if c and t - c.get('at', 0) < ttl:
            continue
        try:
            addrs = sorted({a[4][0] for a in socket.getaddrinfo(n, None)})
        except (OSError, UnicodeError):
            addrs = (c or {}).get('ips', [])
        cache[n] = {'at': t, 'ips': [a for a in addrs if _ip(a)][:64]}
    for n in [n for n in cache if n not in names]:
        del cache[n]
    return cache


def any_ports(hg):
    out = []
    for w in (hg.C.get('EGRESS_ANY') or '').replace(',', ' ').split():
        m = ANY_PORT.fullmatch(w)
        if m and 0 < int(m.group(2)) < 65536:
            out.append((m.group(1), int(m.group(2))))
    return sorted(set(out))


def ruleset(mode, v4, v6, open_tcp, anyp, bridges=('docker0', 'br-*')):
    """The nftables table, as text (fed to nft -f on stdin). observe: every new connection to
    an address outside the allowlist is remembered (sets would4/would6, one day) and allowed;
    enforce: the same connections are refused. TCP connection attempts to closed ports are
    remembered for 15 minutes (probe4/probe6) to count port scans. Nothing here comes from a
    log or an event: addresses are checked by ipaddress before they get here."""
    def elems(xs):
        return f' elements = {{ {", ".join(sorted(xs))} }};' if xs else ''

    def verdict(set4, set6, lead=''):
        add = [f'{lead}meta nfproto ipv4 meta l4proto {{ tcp, udp }} add @{set4} {{ ip daddr . th dport }}',
               f'{lead}meta nfproto ipv6 meta l4proto {{ tcp, udp }} add @{set6} {{ ip6 daddr . th dport }}']
        if mode == 'enforce':
            add += [f'{lead}meta l4proto tcp reject with tcp reset', f'{lead}reject with icmpx admin-prohibited']
        return add

    ports_any = [f'    {p} dport {n} accept' for p, n in anyp]
    dyn = 'flags dynamic,timeout; timeout 1d; size 65535;'
    lines = [
        f'table inet {TABLE} {{',
        f'  set allow4 {{ type ipv4_addr; flags interval;{elems(v4)} }}',
        f'  set allow6 {{ type ipv6_addr; flags interval;{elems(v6)} }}',
        f'  set open_tcp {{ type inet_service;{elems([str(p) for p in open_tcp])} }}',
        f'  set would4 {{ type ipv4_addr . inet_service; {dyn} }}',
        f'  set would6 {{ type ipv6_addr . inet_service; {dyn} }}',
        f'  set wouldc4 {{ type ipv4_addr . inet_service; {dyn} }}',
        f'  set wouldc6 {{ type ipv6_addr . inet_service; {dyn} }}',
        '  set probe4 { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 15m; size 65535; }',
        '  set probe6 { type ipv6_addr . inet_service; flags dynamic,timeout; timeout 15m; size 65535; }',
        '  chain output {',
        '    type filter hook output priority 0; policy accept;',
        '    oifname "lo" accept',
        '    meta mark & 0x00ff0000 == 0x00080000 accept',
        '    oifname "tailscale0" accept',
        '    ct state established,related accept',
        '    meta l4proto { icmp, ipv6-icmp } accept',
        '    ip daddr @allow4 accept',
        '    ip6 daddr @allow6 accept',
        *ports_any,
        *verdict('would4', 'would6', '    '),
        '  }',
        '  chain containers {',
        *[f'    oifname "{b}" return' for b in bridges],
        '    ip daddr @allow4 return',
        '    ip6 daddr @allow6 return',
        '    meta l4proto { icmp, ipv6-icmp } return',
        *ports_any,
        *verdict('wouldc4', 'wouldc6', '    '),
        '  }',
        '  chain forward {',
        '    type filter hook forward priority -1; policy accept;',
        '    ct state established,related accept',
        *[f'    iifname "{b}" jump containers' for b in bridges],
        '  }',
        '  chain input {',
        '    type filter hook input priority -1; policy accept;',
        '    iifname "lo" accept',
        '    tcp flags & (fin|syn|rst|ack) == syn tcp dport != @open_tcp meta nfproto ipv4 add @probe4 { ip saddr . tcp dport }',
        '    tcp flags & (fin|syn|rst|ack) == syn tcp dport != @open_tcp meta nfproto ipv6 add @probe6 { ip6 saddr . tcp dport }',
        '  }',
        '}',
    ]
    return '\n'.join(lines) + '\n'


def egress_apply(hg, env, force=False):
    """Load the table for the mode in guard.conf (or take it away when off). Re-resolves the
    allowlist hourly; reloads only when something changed. Returns (ok, message)."""
    mode = egress_mode(hg)
    eg = env.setdefault('egress', {})
    if not _which('nft'):
        eg['problem'] = 'nft is not installed (apt install nftables)'
        return mode == 'off', eg['problem']
    if mode == 'off':
        hg.sh(f'nft delete table inet {TABLE} 2>/dev/null', 20)       # whatever the state file says
        eg['loaded'] = False
        return True, 'off'
    t = time.time()
    nets, names = allow_entries(hg)
    cache = resolve(names, eg.setdefault('resolved', {}), t)
    v4, v6 = set(), set()
    for n in list(nets) + [ip for c in cache.values() for ip in c['ips']]:
        net = ipaddress.ip_network(n, strict=False)
        (v4 if net.version == 4 else v6).add(str(net))
    v4, v6 = _collapse(v4), _collapse(v6)
    ports = listening(hg) or set()
    open_tcp = sorted({int(p.split('/')[1]) for p in ports if p.startswith('tcp/')})
    text = ruleset(mode, v4, v6, open_tcp, any_ports(hg))
    digest = hashlib.sha256(text.encode()).hexdigest()
    if not force and eg.get('loaded') and eg.get('digest') == digest:
        return True, 'unchanged'
    # one transaction: the table is made if missing, then replaced as a whole, or nothing changes
    # (egress_step reads what the sets saw before it calls this)
    rc, out_ = hg.sh('nft -f -', 30, input=f'table inet {TABLE}\ndelete table inet {TABLE}\n{text}')
    if rc != 0:
        eg['problem'] = out_[:300]
        return False, out_[:300]
    eg.update(loaded=True, digest=digest, mode=mode, at=t, allow4=len(v4), allow6=len(v6))
    eg.pop('problem', None)
    return True, f'{mode}: {len(v4)} IPv4 and {len(v6)} IPv6 allowlist entries'


def _collapse(nets):
    try:
        return {str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in nets)}
    except (ValueError, TypeError):
        return set(nets)


def parse_set_json(text):
    """[(addr, port), ...] from `nft -j list set ...` (with or without timeouts)."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for item in data.get('nftables', []) if isinstance(data, dict) else []:
        s = item.get('set') if isinstance(item, dict) else None
        if not isinstance(s, dict):
            continue
        for el in s.get('elem', []) or []:
            val = el.get('elem', {}).get('val') if isinstance(el, dict) and 'elem' in el else el
            if isinstance(val, dict) and 'concat' in val and len(val['concat']) == 2:
                a, p = val['concat']
                if isinstance(a, str) and _ip(a) and isinstance(p, int) and 0 <= p < 65536:
                    out.append((_ip(a), p))
    return out


def read_sets(hg):
    out = {}
    for name in ('would4', 'would6', 'wouldc4', 'wouldc6', 'probe4', 'probe6'):
        rc, text = hg.sh(f'nft -j list set inet {TABLE} {name} 2>/dev/null', 20)
        out[name] = parse_set_json(text) if rc == 0 else []
    return out


def egress_step(hg, env):
    """Apply the table, then turn what the sets saw into ledger events: each new outbound
    destination outside the allowlist (would_block in observe, blocked in enforce) and, per
    address, how many closed ports it tried (port_probe)."""
    mode = egress_mode(hg)
    eg = env.setdefault('egress', {})
    if eg.get('loaded') and hg.sh(f'nft list table inet {TABLE} >/dev/null 2>&1', 20)[0] != 0:
        eg['loaded'] = False                               # gone (a reboot, nft flush): load it again
    sets = read_sets(hg) if eg.get('loaded') else {}       # before a reload empties them
    ok, msg = egress_apply(hg, env)
    if mode == 'off' or not ok:
        return []
    t = time.time()
    if mode == 'observe' and not eg.get('observe_since'):
        eg['observe_since'] = t
    kind = 'blocked' if mode == 'enforce' else 'would_block'
    known = eg.setdefault('seen', {})
    events = []
    for name, origin in (('would4', 'host'), ('would6', 'host'), ('wouldc4', 'container'), ('wouldc6', 'container')):
        for addr, port in sets.get(name, []):
            k = f'{kind}|{origin}|{addr}|{port}'          # seen in observe, then refused in enforce: both recorded
            if k in known:
                continue
            known[k] = t
            events.append({'src': 'egress', 'kind': kind, 'at': t, 'dst': addr, 'port': port, 'from': origin})
    for k in [k for k, v in known.items() if t - v > 86400]:
        del known[k]
    if len(known) > 20000:
        for k in sorted(known, key=known.get)[:len(known) - 20000]:
            del known[k]
    probes = eg.setdefault('probes', {})
    per = {}
    for addr, port in sets.get('probe4', []) + sets.get('probe6', []):
        k = f'{addr}|{port}'
        if k in probes:
            continue
        probes[k] = t
        per[addr] = per.get(addr, 0) + 1
    for k in [k for k, v in probes.items() if t - v > 900]:
        del probes[k]
    events += [{'src': 'net', 'kind': 'port_probe', 'at': t, 'ip': a, 'ports': n} for a, n in sorted(per.items())]
    recent = eg.setdefault('recent', [])
    recent.extend({'at': e['at'], 'dst': e['dst'], 'port': e['port'], 'from': e['from'], 'kind': kind}
                  for e in events if e['src'] == 'egress')
    eg['recent'] = recent[-300:]
    return events


def egress_cmd(hg, args):
    sub = args[0] if args else 'status'
    env = hg.load('envelope.json')
    eg = env.setdefault('egress', {})
    if sub in ('observe', 'enforce', 'off'):
        if sub == 'enforce':
            since = eg.get('observe_since')
            days = float(hg.C.get('EGRESS_OBSERVE_DAYS') or 7)
            if '--now' not in args and (egress_mode(hg) != 'observe' or not since or time.time() - since < days * 86400):
                print(f'Enforce only after at least {days:g} days in observe mode, once the report of what would be '
                      'blocked has been read (sudo hostguard egress status). Add --now to switch anyway.')
                return 2
        hg.set_conf('EGRESS', sub)
        if sub == 'observe' and not eg.get('observe_since'):
            eg['observe_since'] = time.time()
        if sub == 'off':
            eg.pop('observe_since', None)
        ok, msg = egress_apply(hg, env, force=True)
        hg.save(env, 'envelope.json')
        record(hg, 'hostguard', 'egress_mode', mode=sub, by='console')
        if sub == 'enforce':
            hg.mail('Outbound blocking switched to enforce', 'An admin on the server switched outbound blocking to enforce: '
                    'connections to addresses outside the allowlist are refused from now on.\n\n'
                    'Back to observe at once: sudo hostguard egress observe', level='alert', category='Host change')
        print(f'egress {sub}: {msg}' + ('' if ok else ' (NOT applied)'))
        return 0 if ok else 1
    if sub == 'apply':
        if egress_mode(hg) == 'off' and not eg.get('loaded'):
            print('egress: off')                           # at boot: nothing to do, nothing written
            return 0
        ok, msg = egress_apply(hg, env, force=True)
        hg.save(env, 'envelope.json')
        print(f'egress: {msg}')
        return 0 if ok else 1
    recent = eg.get('recent', [])[-40:]
    print(f'egress: {egress_mode(hg)}' + (f', observing since {hg.stamp(eg["observe_since"])}' if eg.get('observe_since') else '')
          + (f'; problem: {eg["problem"]}' if eg.get('problem') else ''))
    print(f'allowlist: {eg.get("allow4", 0)} IPv4 and {eg.get("allow6", 0)} IPv6 entries; add more with EGRESS_ALLOW in guard.conf')
    if recent:
        print('would be blocked / blocked (newest last):')
        for r in recent:
            print(f'  {hg.stamp(r["at"])}  {r["kind"]:<11} {r["from"]:<9} {r["dst"]} port {r["port"]}')
    return 0


# ---------------------------------------------------------------- correlation rules
LEVEL_MAIL = {'Low': 'info', 'Moderate': 'alert', 'Critical': 'critical'}


def _es(*kinds):
    return lambda e: e.get('src') == 'edgeshell' and e.get('kind') in kinds


def _src(src, *kinds):
    return lambda e: e.get('src') == src and e.get('kind') in kinds


def _and(*fs):
    return lambda e: all(f(e) for f in fs)


SEMVER = re.compile(r'v?\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?')

# shapes: threshold (count, or distinct values, or a sum, in a window, per key), sequence (steps
# in order by the same key within a window), new value (a value never seen before for a key)
RULES = [
    {'id': 'HG-001', 'name': 'MFA fatigue, then a sign-in from a new address, then a role change', 'level': 'Critical',
     'attack': ['T1621', 'T1078', 'T1098'], 'shape': 'sequence', 'by': 'user', 'window': 3600,
     'steps': [(_es('mfa_fail'), 3), (_and(_es('mfa_ok'), lambda e: e.get('_new_ip')), 1), (_es('role_change'), 1)]},
    {'id': 'HG-002', 'name': 'A token used from a new address, then commands on many nodes', 'level': 'Critical',
     'attack': ['T1550.001', 'T1072'], 'shape': 'sequence', 'by': 'user', 'window': 3600,
     'steps': [(_es('token_new_ip'), 1), (_es('node_command'), 3, 'node')]},
    {'id': 'HG-003', 'name': 'An admin signed in from an address never seen, outside working hours', 'level': 'Moderate',
     'attack': ['T1078'], 'shape': 'new_value', 'by': 'user', 'value': 'ip', 'learn': _es('login_ok'),
     'when': lambda e: e.get('_role') == 'admin' and e.get('_off_hours')},
    {'id': 'HG-004', 'name': 'An address banned by fail2ban then signs in to EdgeShell', 'level': 'Critical',
     'attack': ['T1110', 'T1078'], 'shape': 'sequence', 'by': 'ip', 'window': 86400,
     'steps': [(_src('fail2ban', 'ban'), 1), (_es('login_ok'), 1)]},
    {'id': 'HG-005', 'name': 'A service user started a shell, then the server reached a new address', 'level': 'Critical',
     'attack': ['T1059.004', 'T1071'], 'shape': 'sequence', 'by': None, 'window': 600,
     'steps': [(_src('edr', 'service_shell'), 1), (_src('egress', 'would_block', 'blocked'), 1)]},
    {'id': 'HG-006', 'name': 'An update asked for a version that is not a published release', 'level': 'Moderate',
     'attack': ['T1195.002'], 'shape': 'threshold', 'by': 'component', 'count': 1, 'window': 3600,
     'match': _and(_es('update_request'), lambda e: e.get('_unpublished'))},
    {'id': 'HG-007', 'name': 'EdgeShell password guessing from one address', 'level': 'Moderate',
     'attack': ['T1110.001'], 'shape': 'threshold', 'by': 'ip', 'count': 10, 'window': 600, 'match': _es('login_fail')},
    {'id': 'HG-008', 'name': 'Password spraying: one address tried many EdgeShell accounts', 'level': 'Moderate',
     'attack': ['T1110.003'], 'shape': 'threshold', 'by': 'ip', 'distinct': 'user', 'count': 5, 'window': 1800,
     'match': _es('login_fail')},
    {'id': 'HG-009', 'name': 'One EdgeShell account attacked from many addresses', 'level': 'Moderate',
     'attack': ['T1110'], 'shape': 'threshold', 'by': 'user', 'distinct': 'ip', 'count': 5, 'window': 1800,
     'match': _es('login_fail')},
    {'id': 'HG-010', 'name': 'Second-factor codes guessed for one account', 'level': 'Moderate',
     'attack': ['T1110', 'T1621'], 'shape': 'threshold', 'by': 'user', 'count': 5, 'window': 900, 'match': _es('mfa_fail')},
    {'id': 'HG-011', 'name': 'A sign-in from a new address, then a role change', 'level': 'Critical',
     'attack': ['T1098', 'T1078'], 'shape': 'sequence', 'by': 'user', 'window': 1800,
     'steps': [(_and(_es('login_ok'), lambda e: e.get('_new_ip')), 1), (_es('role_change'), 1)]},
    {'id': 'HG-012', 'name': 'A new account made admin within the hour', 'level': 'Moderate',
     'attack': ['T1136', 'T1098'], 'shape': 'sequence', 'by': 'target', 'window': 3600,
     'steps': [(_es('user_create'), 1), (_and(_es('role_change'), lambda e: e.get('role') == 'admin'), 1)]},
    {'id': 'HG-013', 'name': 'Accounts deleted or locked in bulk', 'level': 'Moderate',
     'attack': ['T1531'], 'shape': 'threshold', 'by': 'user', 'count': 3, 'window': 600,
     'match': _es('user_delete', 'user_lock')},
    {'id': 'HG-014', 'name': 'An API token made from an address never seen for that user', 'level': 'Moderate',
     'attack': ['T1528'], 'shape': 'threshold', 'by': 'user', 'count': 1, 'window': 3600,
     'match': _and(_es('token_create'), lambda e: e.get('_new_ip'))},
    {'id': 'HG-015', 'name': 'Commands sent to many nodes by one user', 'level': 'Moderate',
     'attack': ['T1072'], 'shape': 'threshold', 'by': 'user', 'distinct': 'node', 'count': 10, 'window': 600,
     'match': _es('node_command')},
    {'id': 'HG-016', 'name': 'Terminals opened on many nodes by one user', 'level': 'Low',
     'attack': ['T1021.004'], 'shape': 'threshold', 'by': 'user', 'distinct': 'node', 'count': 5, 'window': 600,
     'match': _es('terminal_open')},
    {'id': 'HG-017', 'name': 'Settings changed after a sign-in from a new address', 'level': 'Moderate',
     'attack': ['T1562'], 'shape': 'sequence', 'by': 'user', 'window': 1800,
     'steps': [(_and(_es('login_ok'), lambda e: e.get('_new_ip')), 1), (_es('settings_change'), 1)]},
    {'id': 'HG-018', 'name': 'An update asked for and rolled out by the same user within 10 minutes', 'level': 'Low',
     'attack': ['T1078'], 'shape': 'sequence', 'by': 'user', 'window': 600,
     'steps': [(_es('update_request'), 1), (_es('approval'), 1)]},
    {'id': 'HG-019', 'name': 'SSH login from an address fail2ban banned this week', 'level': 'Critical',
     'attack': ['T1110', 'T1078'], 'shape': 'sequence', 'by': 'ip', 'window': 7 * 86400,
     'steps': [(_src('fail2ban', 'ban'), 1), (_src('sshd', 'login_ok'), 1)]},
    {'id': 'HG-020', 'name': 'Distributed SSH guessing from many addresses', 'level': 'Low',
     'attack': ['T1110'], 'shape': 'threshold', 'by': None, 'distinct': 'ip', 'count': 20, 'window': 600,
     'match': _src('sshd', 'login_fail')},
    {'id': 'HG-021', 'name': 'SSH login from an address never seen for that account', 'level': 'Low',
     'attack': ['T1078'], 'shape': 'new_value', 'by': 'user', 'value': 'ip', 'learn': _src('sshd', 'login_ok')},
    {'id': 'HG-022', 'name': 'MQTT broker password guessing from one address', 'level': 'Moderate',
     'attack': ['T1110'], 'shape': 'threshold', 'by': 'ip', 'count': 10, 'window': 600, 'match': _src('mqtt', 'auth_fail')},
    {'id': 'HG-023', 'name': 'The server reached for many unknown destinations', 'level': 'Moderate',
     'attack': ['T1071', 'T1048'], 'shape': 'threshold', 'by': None, 'distinct': 'dst', 'count': 10, 'window': 600,
     'match': _src('egress', 'would_block', 'blocked')},
    {'id': 'HG-024', 'name': 'Port scan: one address tried many closed ports', 'level': 'Low',
     'attack': ['T1046'], 'shape': 'threshold', 'by': 'ip', 'sum': 'ports', 'count': 10, 'window': 600,
     'match': _src('net', 'port_probe')},
    {'id': 'HG-025', 'name': 'A program ran from a temporary folder', 'level': 'Critical',
     'attack': ['T1059', 'T1105'], 'shape': 'threshold', 'by': 'exe', 'count': 1, 'window': 3600,
     'match': _src('edr', 'exec_tmp')},
    {'id': 'HG-026', 'name': 'A program file named like a kernel thread', 'level': 'Critical',
     'attack': ['T1036.004'], 'shape': 'threshold', 'by': 'exe', 'count': 1, 'window': 3600,
     'match': _src('edr', 'kthread_imitation')},
    {'id': 'HG-027', 'name': 'A process attached to another one (ptrace)', 'level': 'Moderate',
     'attack': ['T1055.008'], 'shape': 'threshold', 'by': 'exe', 'count': 1, 'window': 3600,
     'match': _src('edr', 'ptrace')},
    {'id': 'HG-028', 'name': 'A new listening port', 'level': 'Low',
     'attack': ['T1571'], 'shape': 'new_value', 'by': None, 'value': 'port', 'learn': _src('edr', 'listen_new'),
     'always': True},
    {'id': 'HG-029', 'name': 'A service user started a shell for the first time', 'level': 'Moderate',
     'attack': ['T1059.004'], 'shape': 'new_value', 'by': 'uid', 'value': 'exe', 'learn': _src('edr', 'service_shell'),
     'always': True},
    {'id': 'HG-030', 'name': 'Web probing: many refused requests from one address', 'level': 'Low',
     'attack': ['T1595'], 'shape': 'threshold', 'by': 'ip', 'sum': 'count', 'count': 30, 'window': 600,
     'match': _src('nginx', 'web_denied')},
    # 0.8: the node guard (src node); they recommend a quarantine, they never send one
    {'id': 'HG-031', 'name': 'A node\'s SSH settings changed', 'level': 'Moderate',
     'attack': ['T1098.004', 'T1556'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'ssh_drift')},
    {'id': 'HG-032', 'name': 'A new account that can log in on a node', 'level': 'Moderate',
     'attack': ['T1136.001'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'user_new')},
    {'id': 'HG-033', 'name': 'A second root account or a sudoers change on a node', 'level': 'Critical',
     'attack': ['T1548.003', 'T1136.001'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'sudoers', 'user_root')},
    {'id': 'HG-034', 'name': 'A new listening port on a node', 'level': 'Low',
     'attack': ['T1571'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'port_new')},
    {'id': 'HG-035', 'name': 'A program from a temporary folder, a miner or a fake kernel thread on a node', 'level': 'Critical',
     'attack': ['T1059', 'T1496', 'T1036.004'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'exec_tmp', 'miner', 'kthread_name')},
    {'id': 'HG-036', 'name': 'A watched file changed on a node', 'level': 'Low',
     'attack': ['T1565.001', 'T1053.003'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'file_change')},
    {'id': 'HG-037', 'name': 'The same kind of finding on three nodes within the hour', 'level': 'Critical',
     'attack': ['T1072'], 'shape': 'threshold', 'by': 'kind', 'distinct': 'node', 'count': 3, 'window': 3600,
     'match': _src('node', 'ssh_drift', 'user_new', 'user_root', 'sudoers', 'exec_tmp', 'miner', 'kthread_name')},
    {'id': 'HG-038', 'name': 'A node report refused (forged, replayed or from an unknown key)', 'level': 'Moderate',
     'attack': ['T1565.002', 'T1556'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'report_refused')},
    {'id': 'HG-039', 'name': 'A node refused an action (not signed by this hub, replayed or not a fixed action)', 'level': 'Critical',
     'attack': ['T1565.002'], 'shape': 'threshold', 'by': 'node', 'count': 1, 'window': 3600,
     'match': _src('node', 'action_refused')},
    {'id': 'HG-040', 'name': 'A first finding from a node, then a new account or root on it within the hour', 'level': 'Critical',
     'attack': ['T1078', 'T1136'], 'shape': 'sequence', 'by': 'node', 'window': 3600,
     'steps': [(_src('node', 'exec_tmp', 'miner', 'kthread_name', 'port_new'), 1), (_src('node', 'user_new', 'user_root', 'sudoers'), 1)]},
]
RULE_IDS = {r['id'] for r in RULES}
NODE_RULES = {'HG-031', 'HG-032', 'HG-033', 'HG-034', 'HG-035', 'HG-036', 'HG-038', 'HG-039', 'HG-040'}


def _key(r, e):
    by = r.get('by')
    if by is None:
        return '*'
    v = e.get(by)
    return str(v)[:130] if v not in (None, '') else None


def off_hours(t, hours, days):
    """Outside working hours (local time): WORK_HOURS like 08-20, WORK_DAYS like Mon-Fri."""
    lt = time.localtime(t)
    m = re.fullmatch(r'(\d{1,2})-(\d{1,2})', hours or '08-20')
    start, end = (int(m.group(1)), int(m.group(2))) if m else (8, 20)
    names = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
    want = set()
    for part in (days or 'Mon-Fri').lower().replace(',', ' ').split():
        if '-' in part:
            a, b = part.split('-', 1)
            if a[:3] in names and b[:3] in names:
                i, j = names.index(a[:3]), names.index(b[:3])
                want.update(names[i:j + 1] if i <= j else names[i:] + names[:j + 1])
        elif part[:3] in names:
            want.add(part[:3])
    return names[lt.tm_wday] not in want or not start <= lt.tm_hour < end


def annotate(hg, mem, e):
    """Facts a rule needs that are not in the event itself: a new address for this user (only
    once the user has a history), the user's role as last seen, outside working hours, an
    unpublished release."""
    user, ip = e.get('user'), e.get('ip')
    if e.get('src') in ('edgeshell', 'sshd') and user and ip and e.get('kind') in ('login_ok', 'mfa_ok', 'token_create',
                                                                                   'token_new_ip'):
        seen = mem.setdefault('seen_ip', {}).setdefault(f'{e["src"]}:{user}', [])
        e['_new_ip'] = bool(seen) and ip not in seen
        if ip not in seen:
            seen.append(ip)
            del seen[:-50]
        _cap(mem['seen_ip'], 5000)
    if e.get('src') == 'edgeshell':
        roles = mem.setdefault('roles', {})
        if e.get('kind') in ('role_change', 'user_create') and e.get('target') and e.get('role'):
            roles[e['target']] = e['role']
        if e.get('kind') == 'login_ok' and e.get('role') and user:
            roles[user] = e['role']
        _cap(roles, 5000)
        if user:
            e['_role'] = roles.get(user, '')
        if e.get('kind') == 'update_request':
            v = str(e.get('version', ''))
            known = (mem.get('releases') or {}).get(e.get('component', ''))
            e['_unpublished'] = not SEMVER.fullmatch(v) or (known is not None and v.lstrip('v') not in known)
    e['_off_hours'] = off_hours(float(e.get('at') or time.time()), hg.C.get('WORK_HOURS'), hg.C.get('WORK_DAYS'))
    return e


def _cap(d, n):
    if len(d) > n:
        for k in list(d)[:len(d) - n]:
            del d[k]


def evaluate(hg, mem, events):
    """Run every rule over the events, in order. Returns the matches."""
    off = set((hg.C.get('RULES_OFF') or '').replace(',', ' ').split())
    matches = []
    for e in events:
        if e.get('src') == 'rules':
            continue
        annotate(hg, mem, e)
        t = float(e.get('at') or time.time())
        for r in RULES:
            if r['id'] in off:
                continue
            m = _one(r, mem, e, t)
            if m:
                k, evidence = m
                cool = mem.setdefault('cool', {})
                ck = f'{r["id"]}|{k}'
                if t - cool.get(ck, 0) < max(r.get('window', 3600), 600):
                    continue
                cool[ck] = t
                matches.append({'at': t, 'rule': r['id'], 'name': r['name'], 'level': r['level'], 'attack': r['attack'],
                                'shape': r['shape'], 'key': k, 'evidence': evidence[-6:]})
    cool = mem.get('cool', {})
    for k in [k for k, v in cool.items() if time.time() - v > 8 * 86400]:
        del cool[k]
    _cap(cool, 20000)
    return matches


def _brief(e):
    parts = [time.strftime('%H:%M:%S', time.localtime(float(e.get('at') or 0))), f'{e.get("src")}/{e.get("kind")}']
    for f in ('ip', 'user', 'node', 'label', 'role', 'dst', 'port', 'exe', 'jail', 'ports', 'count', 'version', 'file',
              'program', 'settings', 'reason'):
        if e.get(f) not in (None, ''):
            v = str(e[f])
            parts.append(f'{f}={v[:12] + ".." if f == "user" and len(v) > 14 else v[:80]}')
    return ' '.join(parts)


def _one(r, mem, e, t):
    shape = r['shape']
    if shape == 'threshold':
        if not r['match'](e):
            return None
        k = _key(r, e)
        if k is None:
            return None
        store = mem.setdefault('thr', {}).setdefault(r['id'], {})
        rows = [x for x in store.get(k, []) if t - x[0] <= r['window']]
        val = 1
        if r.get('distinct'):
            val = str(e.get(r['distinct']) or '')
        elif r.get('sum'):
            try:
                val = int(e.get(r['sum']) or 0)
            except (TypeError, ValueError):
                val = 0
        rows.append([t, val, _brief(e)])
        del rows[:-500]
        if r.get('distinct'):
            n = len({x[1] for x in rows if x[1]})
        elif r.get('sum'):
            n = sum(x[1] for x in rows)
        else:
            n = len(rows)
        if n >= r['count']:
            store.pop(k, None)
            return k, [x[2] for x in rows]
        store[k] = rows
        _cap(store, 2000)
        return None
    if shape == 'sequence':
        k = _key(r, e)
        if k is None:
            return None
        store = mem.setdefault('seq', {}).setdefault(r['id'], {})
        st = store.get(k)
        if st and t - st['t0'] > r['window']:
            st = None
        steps = r['steps']
        i = st['step'] if st else 0
        step = steps[i]
        if not step[0](e):
            if st is None and i == 0:
                return None
            if st is not None:
                store[k] = st
            return None
        if st is None:
            st = {'step': 0, 't0': t, 'n': [], 'ev': []}
        want, distinct = step[1], (step[2] if len(step) > 2 else None)
        st['n'].append(str(e.get(distinct) or '') if distinct else 1)
        st['ev'].append(_brief(e))
        got = len(set(st['n'])) if distinct else len(st['n'])
        if got >= want:
            st['step'] += 1
            st['n'] = []
            if st['step'] >= len(steps):
                store.pop(k, None)
                return k, st['ev'][-12:]
        st['ev'] = st['ev'][-12:]
        store[k] = st
        _cap(store, 2000)
        return None
    if shape == 'new_value':
        if not r['learn'](e):
            return None
        k = _key(r, e)
        v = e.get(r['value'])
        if k is None or v in (None, ''):
            return None
        store = mem.setdefault('nv', {}).setdefault(r['id'], {})
        seen = store.setdefault(k, [])
        v = str(v)[:130]
        if v in seen:
            return None
        fire = (bool(seen) or r.get('always')) and r.get('when', lambda _e: True)(e)
        seen.append(v)
        del seen[:-200]
        _cap(store, 5000)
        return (f'{k}|{v}' if k != '*' else v, [_brief(e)]) if fire else None
    return None


def rules_step(hg, env):
    """Read the ledger lines written since the last run (by any job), run the rules, write each
    match back into the ledger, mail them (one mail per run, at the worst level), keep the
    last 300 for the export (edge-intelligence and the dashboard)."""
    if not on(hg, 'RULES'):
        return []
    mem = hg.load('rules.json')
    days = ledger_days(hg)
    pos = mem.get('pos')
    if not pos:                    # switched on: from now on (a ledger kept before is not replayed)
        mem['pos'] = {'day': days[-1], 'line': ledger_lines(hg, days[-1], 0)[0]} if days else {'day': utc_day(), 'line': 0}
        hg.save(mem, 'rules.json')
        return []
    if not days:
        return []
    events = []
    for day in [d for d in days if d >= pos['day']]:
        same = day == pos['day']
        n, off, evs = ledger_from(hg, day, pos['line'] if same else 0, pos.get('off', 0) if same else 0)
        events += evs
        pos = {'day': day, 'line': n, 'off': off}
    mem['pos'] = pos
    matches = evaluate(hg, mem, events)
    hg.save(mem, 'rules.json')
    if matches:
        append(hg, [{'src': 'rules', 'kind': 'match', 'at': m['at'], 'rule': m['rule'], 'level': m['level'],
                     'attack': m['attack'], 'key': m['key']} for m in matches])
        # the matches just written are not read back as events (src rules is skipped)
        rank = {'Low': 0, 'Moderate': 1, 'Critical': 2}
        worst = max(matches, key=lambda m: rank[m['level']])['level']
        body = []
        for m in matches:
            hint = ''
            if m['rule'] in NODE_RULES and re.fullmatch(r'[0-9a-f]{16}', str(m['key'])):
                hint = (f'\n  If it is not expected, quarantine the node (an admin decides): '
                        f'sudo hostguard nodes quarantine {m["key"]} --hours 4 --reason "{m["rule"]}"')
            body.append(f'[{m["level"]}] {m["rule"]} {m["name"]}\n  ATT&CK: {", ".join(m["attack"])}\n  for: {m["key"]}\n'
                        + '\n'.join('    ' + x for x in m['evidence']) + hint)
        subject = (f'{matches[0]["rule"]}: {matches[0]["name"]}' if len(matches) == 1
                   else f'{len(matches)} correlation rule matches ({worst} at worst)')
        hg.mail(subject, '\n\n'.join(body) + '\n\nThe rules: sudo hostguard rules. The evidence is in the ledger: '
                'sudo hostguard ledger status. edge-intelligence sees these matches and may recommend an action; only the '
                'fixed actions (ban, hold, alert) can run without an admin.', level=LEVEL_MAIL[worst], category='Correlation')
        keep = env.setdefault('matches', [])
        keep.extend(matches)
        env['matches'] = keep[-300:]
    return matches


def rules_cmd(hg, args):
    off = set((hg.C.get('RULES_OFF') or '').replace(',', ' ').split())
    print(f'correlation rules: {"on" if on(hg, "RULES") else "off (RULES=1 in guard.conf)"}')
    for r in RULES:
        print(f'  {r["id"]}  {r["level"]:<8}  {r["shape"]:<9}  {",".join(r["attack"]):<22}  {r["name"]}'
              + ('  (off: RULES_OFF)' if r['id'] in off else ''))
    return 0


def releases_step(hg, env):
    """Published releases of the components EdgeShell updates (RELEASE_REPOS, e.g.
    "edgeshell=owner/repo"), read every 6 hours from GitHub's public API (through the
    unprivileged fetcher when PRIV_SPLIT=1). Without them, HG-006 checks the version's shape."""
    spec = (hg.C.get('RELEASE_REPOS') or '').split()
    if not spec or not on(hg, 'RULES') or time.time() - env.get('releases_at', 0) < 6 * 3600:
        return
    env['releases_at'] = time.time()
    mem = hg.load('rules.json')
    rel = mem.setdefault('releases', {})
    for item in spec[:20]:
        comp, _, repo = item.partition('=')
        if not FIELDS['component'].fullmatch(comp) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,40}/[A-Za-z0-9_.-]{1,100}', repo):
            continue
        try:
            data = json.loads(hg.fetch(f'https://api.github.com/repos/{repo}/releases?per_page=100', timeout=30,
                                       limit=4 * 1024 * 1024))
            rel[comp] = sorted({str(x.get('tag_name', '')).lstrip('v')[:40] for x in data if isinstance(x, dict)} - {''})
        except Exception as e:
            print(f'releases: {comp} not read ({str(e)[:80]})')
    hg.save(mem, 'rules.json')


# ---------------------------------------------------------------- privilege split
DROPINS = {
    'host-guard-feeds.service': (
        '[Service]\n# host-guard PRIV_SPLIT=1: downloads run as the hostguard user (hostguard.py fetch); root only mails\n'
        'NoNewPrivileges=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectHome=yes\nProtectSystem=strict\n'
        'ReadWritePaths=/var/lib/host-guard /var/cache/host-guard -/var/log\nProtectKernelTunables=yes\n'
        'ProtectKernelModules=yes\nProtectControlGroups=yes\nProtectClock=yes\nProtectHostname=yes\n'
        'RestrictSUIDSGID=yes\nRestrictRealtime=yes\nRestrictNamespaces=yes\nLockPersonality=yes\n'
        'SystemCallArchitectures=native\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n'),
    'host-guard-shield.service': (
        '[Service]\n# host-guard PRIV_SPLIT=1: downloads run as the hostguard user; root keeps apt and docker for\n'
        '# the inventory and the fixes, so only options that cannot stop a package update are set\n'
        'PrivateTmp=yes\nProtectHome=read-only\nProtectClock=yes\nRestrictRealtime=yes\nLockPersonality=yes\n'),
}
DROPIN_NAME = '50-host-guard-split.conf'


def split_cmd(hg, args):
    import pwd
    sub = args[0] if args else 'status'
    user = hg.C['SPLIT_USER']
    if sub == 'on':
        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            print(f'no user {user}: run the installer again (sudo host-guard upgrade), it makes it')
            return 2
        try:
            own_folders(hg.C['COLLECT_DIR'], pw.pw_uid, pw.pw_gid)
        except OSError as e:
            print(f'split on refused: {e}')
            return 2
        for unit, text in DROPINS.items():
            folder = f'/etc/systemd/system/{unit}.d'
            os.makedirs(folder, mode=0o755, exist_ok=True)
            hg._write_private(os.path.join(folder, DROPIN_NAME), text, 0o644)
        hg.sh('systemctl daemon-reload', 60)
        hg.set_conf('PRIV_SPLIT', '1')
        print(f'privilege split on: downloads and EdgeShell\'s events are read as {user}')
        return 0
    if sub == 'off':
        for unit in DROPINS:
            p = f'/etc/systemd/system/{unit}.d/{DROPIN_NAME}'
            if os.path.exists(p):
                os.remove(p)
                try:
                    os.rmdir(os.path.dirname(p))
                except OSError:
                    pass
        hg.sh('systemctl daemon-reload', 60)
        hg.set_conf('PRIV_SPLIT', '0')
        print('privilege split off: every job runs as root again, as before 0.7')
        return 0
    try:
        pw = pwd.getpwnam(user)
        who = f'{user} (uid {pw.pw_uid}, shell {pw.pw_shell})'
    except KeyError:
        who = f'{user}: missing'
    print(json.dumps({'PRIV_SPLIT': hg.C['PRIV_SPLIT'], 'user': who, 'collect_dir': hg.C['COLLECT_DIR'],
                      'dropins': [u for u in DROPINS if os.path.exists(f'/etc/systemd/system/{u}.d/{DROPIN_NAME}')]}, indent=1))
    return 0


def own_folders(top, uid, gid):
    """Make TOP and TOP/events folders of uid, 0700, without ever following a link: the user
    owns them and could have put a link there, and root must not chown what it points to."""
    os.makedirs(os.path.dirname(top.rstrip('/')), mode=0o755, exist_ok=True)
    try:
        os.mkdir(top, 0o700)
    except FileExistsError:
        pass
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o700)
        try:
            os.mkdir('events', 0o700, dir_fd=fd)
        except FileExistsError:
            pass
        sub = os.open('events', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            os.fchown(sub, uid, gid)
            os.fchmod(sub, 0o700)
        finally:
            os.close(sub)
    finally:
        os.close(fd)


def split_user_ids(hg):
    """(uid, gid) of the unprivileged user when the split is on and this runs as root, else None."""
    if not on(hg, 'PRIV_SPLIT') or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        return None
    try:
        import pwd
        pw = pwd.getpwnam(hg.C['SPLIT_USER'])
    except (KeyError, ImportError):
        return None
    if pw.pw_uid == 0:
        return None
    return pw.pw_uid, pw.pw_gid


def fetch_unprivileged(hg, ids, url, data, timeout, headers, accept, limit, public_only, hosts=None):
    """One download in a child process that runs as the unprivileged user: no groups, an empty
    environment, no settings or secrets readable, killed after the timeout. TLS, HTTP, gzip
    and redirects all happen there; root only gets the capped bytes back."""
    uid, gid = ids
    req = json.dumps({'url': url, 'data': data, 'timeout': timeout, 'headers': headers or {}, 'accept': accept,
                      'limit': limit, 'public_only': public_only, 'hosts': list(hosts or [])}).encode()
    script = os.path.abspath(getattr(hg, '__file__', None) or '/usr/local/sbin/hostguard')
    import threading
    cap = (limit or hg.FEED_MAX) + 1
    p = subprocess.Popen([sys.executable, '-I', script, 'fetch-child'], stdin=subprocess.PIPE,  # nosec B603
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, user=uid, group=gid, extra_groups=[],
                         umask=0o077, cwd='/', env={'PATH': '/usr/bin:/bin', 'HOSTGUARD_CONF': '/nonexistent',
                                                    'HG_ENV_FILE': '/nonexistent', 'HG_STATE_DIR': '/nonexistent',
                                                    'LANG': 'C.UTF-8'})
    got = {}

    def read(name, stream, n):                    # never more than n bytes: root does not buffer what the child sends
        got[name] = stream.read(n)
        stream.close()
    readers = [threading.Thread(target=read, args=('out', p.stdout, cap), daemon=True),
               threading.Thread(target=read, args=('err', p.stderr, 4096), daemon=True)]
    for r in readers:
        r.start()
    try:
        p.stdin.write(req)
        p.stdin.close()
    except OSError:
        pass
    try:
        p.wait(timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        raise TimeoutError(f'download timed out after {timeout}s') from None
    for r in readers:
        r.join(5)
    out, err = got.get('out', b''), got.get('err', b'')
    if p.returncode != 0:
        msg = re.sub(r'[^\x20-\x7e]', ' ', err.decode('utf-8', 'replace')).strip()[-200:]
        raise ValueError(msg or f'download failed ({p.returncode})')
    if len(out) >= cap:
        raise ValueError('answer larger than the limit')
    return out


def fetch_child(hg):
    """The child side: one request from stdin, the body to stdout. Refuses to run as root."""
    if os.geteuid() == 0:
        sys.stderr.write('fetch-child never runs as root\n')
        return 2
    try:
        q = json.loads(sys.stdin.buffer.read(1024 * 1024))
        body = hg.fetch(q['url'], q.get('data'), int(q.get('timeout') or 60), q.get('headers') or None,
                        q.get('accept') or 'application/json', q.get('limit'), bool(q.get('public_only')),
                        tuple(str(h) for h in q.get('hosts') or [])[:8] or None)
    except Exception as e:
        sys.stderr.write(f'{type(e).__name__}: {str(e)[:200]}\n')
        return 1
    sys.stdout.buffer.write(body)
    return 0


# ---------------------------------------------------------------- the job, the report, the export
def run(hg):
    """`hostguard envelope` (host-guard-envelope.timer, every minute): returns at once when
    every part is off. Otherwise: EdgeShell's events, the logs, the outbound sets into the
    ledger; the correlation rules over the ledger; the daily seal; the published releases."""
    if not anything_on(hg):
        return 0
    env = hg.load('envelope.json')
    events = []
    for step in (events_step, logs_step, egress_step, nodes_step):
        try:
            events += step(hg, env)
        except Exception as e:                       # one source failing never stops the others
            env.setdefault('errors', {})[step.__name__] = f'{hg.stamp()} {str(e)[:200]}'
            print(f'envelope: {step.__name__} failed: {e}')
    if ledger_on(hg):
        append(hg, events)
        for step in (rules_step, seal_step, releases_step):
            try:
                step(hg, env)
            except Exception as e:
                env.setdefault('errors', {})[step.__name__] = f'{hg.stamp()} {str(e)[:200]}'
                print(f'envelope: {step.__name__} failed: {e}')
    env['at'] = time.time()
    hg.save(env, 'envelope.json')
    print(f'envelope: {len(events)} event(s) into the ledger')
    return 0


def nodes_step(hg, env):
    """0.8: the node guard's reports (guard/nodes.py), when NODE_GUARD=1."""
    return hg.nodes_module().step(hg, env) if on(hg, 'NODE_GUARD') else []


def status(hg):
    env = hg.load('envelope.json')
    rows = {'EVENTS': hg.C['EVENTS'], 'LEDGER': 'on' if ledger_on(hg) else 'off', 'RULES': hg.C['RULES'],
            'EGRESS': egress_mode(hg), 'EDR': hg.C['EDR'], 'PRIV_SPLIT': hg.C['PRIV_SPLIT'],
            'last run': hg.stamp(env['at']) if env.get('at') else 'never',
            'matches kept': len(env.get('matches', [])), 'errors': env.get('errors', {})}
    print(json.dumps(rows, indent=1, default=str))
    return 0


def report_lines(hg):
    """The daily report's part: the seals (an off-server copy of each day's final hash), what
    the rules matched, what outbound blocking saw, EdgeShell's events."""
    if not anything_on(hg):
        return []
    env = hg.load('envelope.json')
    day = time.time() - 86400
    lines = ['', '== Security envelope (24 h)']
    s = seals(hg)
    recent = sorted(s)[-3:]
    if ledger_on(hg):
        lines.append('Ledger seals (keep this mail: it proves the ledger was not changed later):')
        lines += [f'  {d}  {s[d]["hash"]}  {s[d]["lines"]} lines, chain {"whole" if s[d].get("chain_ok") else "BROKEN"}, '
                  f'off-site: {s[d].get("remote") or "no"}' for d in recent] or ['  none yet (the first day is sealed after midnight UTC)']
    ms = [m for m in env.get('matches', []) if m['at'] > day]
    if on(hg, 'RULES'):
        lines.append(f'Correlation rule matches: {len(ms)}')
        lines += [f'  {hg.stamp(m["at"])[11:16]}  [{m["level"]}] {m["rule"]} {m["name"]}' for m in ms[-10:]]
    if egress_mode(hg) != 'off':
        eg = env.get('egress', {})
        rec = [r for r in eg.get('recent', []) if r['at'] > day]
        lines.append(f'Outbound ({egress_mode(hg)}): {len(rec)} destination(s) outside the allowlist'
                     + (f'; problem: {eg["problem"]}' if eg.get('problem') else ''))
        lines += [f'  {r["from"]:<9} {r["dst"]} port {r["port"]}' for r in rec[-10:]]
    if on(hg, 'EVENTS'):
        ev = env.get('events', {})
        lines.append(f'EdgeShell events read: {ev.get("read", 0)} in all, dropped: '
                     + (', '.join(f'{k} {n}' for k, n in sorted(ev.get('dropped', {}).items())) or 'none')
                     + (f'; {ev["refused_folder"]}' if ev.get('refused_folder') else ''))
    if on(hg, 'EDR'):
        audit = 'rules loaded' if os.path.exists(AUDIT_RULES_FILE) else 'not used (the /proc checks run)'
        lines.append(f'Behaviour checks: auditd {audit}')
    return lines


def export_part(hg):
    """For the dashboard and edge-intelligence (in status.json; no secrets, no user names)."""
    if not anything_on(hg):
        return {}
    env = hg.peek('envelope.json')
    s = seals(hg)
    eg = env.get('egress', {})
    return {'on': {'events': on(hg, 'EVENTS'), 'ledger': ledger_on(hg), 'rules': on(hg, 'RULES'),
                   'egress': egress_mode(hg), 'edr': on(hg, 'EDR'), 'split': on(hg, 'PRIV_SPLIT')},
            'matches': env.get('matches', [])[-100:],
            'seals': {d: {k: s[d].get(k) for k in ('hash', 'lines', 'chain_ok', 'remote')} for d in sorted(s)[-14:]},
            'egress': {'recent': eg.get('recent', [])[-100:], 'problem': eg.get('problem', '')},
            'events': {k: v for k, v in env.get('events', {}).items() if k in ('at', 'read', 'dropped', 'refused_folder')}}


def cli(hg, args):
    cmd, rest = args[0], args[1:]
    if cmd == 'envelope':
        return status(hg) if rest[:1] == ['status'] else run(hg)
    if cmd == 'ledger':
        return ledger_cmd(hg, rest)
    if cmd == 'events':
        return events_cmd(hg, rest)
    if cmd == 'events-collect':
        return events_collect(hg)
    if cmd == 'egress':
        return egress_cmd(hg, rest)
    if cmd == 'edr':
        return edr_cmd(hg, rest)
    if cmd == 'rules':
        return rules_cmd(hg, rest)
    if cmd == 'split':
        return split_cmd(hg, rest)
    if cmd == 'fetch-child':
        return fetch_child(hg)
    if cmd == 'nodes':
        return hg.nodes_module().cli(hg, rest)
    print(__doc__)
    return 2
