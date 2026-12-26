#!/usr/bin/env python3
"""host-guard node guard (0.8): a small watcher on each edge node, installed as an EdgeShell app
(esapp), reporting to the hub (host-guard on the central server). Standard library only,
Python 3.7+, for Raspberry Pi-class aarch64 Linux nodes (docs/NODE-GUARD.md).

It watches, every NODE_EVERY_S seconds (300), and reports what changed since the first run:
  ssh_drift      sshd's settings changed (PermitRootLogin, PasswordAuthentication, ...)
  user_new       a new account that can log in; user_root: a second UID 0 account
  sudoers        /etc/sudoers or /etc/sudoers.d changed
  port_new       a new listening port (/proc/net)
  exec_tmp       a program started from /tmp, /var/tmp or /dev/shm
  miner          a known miner's name; kthread_name: a program named like a kernel thread
  file_change    a watched file changed (passwd, group, crontab, cron.d, units, ld.so.preload)

It acts on one thing only: a quarantine or release signed by the hub's key (hub.pub, shipped
with the app), naming this node's own key, fresh, never seen before, with an end time. A
quarantine lets through only the management VPN (VPN_IFACE, its own packets) and the heartbeat
broker (HEARTBEAT_HOSTS); everything else in and out is dropped until the hub releases it or the
end time passes. Nothing in an action is ever run: there is no command to give.

Files, all in APP_DATA (the app's own folder; nothing else is written):
  node.key        this node's private key (made on first start, 0600)
  state.json      the baseline and what was reported
  outbox/         signed reports for the hub (EdgeShell collects them)
  inbox/          signed actions from the hub (EdgeShell delivers them)
  status.json     what the node guard last did, for EdgeShell to show

  run.py            the service           run.py --once     one pass (tests, a first look)
  run.py --health   esapp's health check  run.py --key      print this node's public key
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519  # noqa: E402  (the same file as host-guard's guard/ed25519.py)

VERSION = '0.8.0'
DATA = os.environ.get('APP_DATA', os.path.join(HERE, 'data'))
EVERY_S = int(os.environ.get('NODE_EVERY_S', '300') or 300)
PROC = os.environ.get('NODE_PROC', '/proc')
ETC = os.environ.get('NODE_ETC', '/etc')
NFT = os.environ.get('NODE_NFT', '/usr/sbin/nft')
HUB_PUB = os.environ.get('NODE_HUB_PUB', os.path.join(HERE, 'hub.pub'))
VPN_IFACE = os.environ.get('VPN_IFACE', 'tailscale0')
VPN_ALLOW = os.environ.get('VPN_ALLOW', '')
HEARTBEAT_HOSTS = os.environ.get('HEARTBEAT_HOSTS', '')
TABLE = 'node_guard'
NAME = re.compile(r'[0-9a-f]{12}-[0-9a-f]{6}\.json')
IFACE = re.compile(r'[A-Za-z0-9_.-]{1,15}')
HOSTPORT = re.compile(r'([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,45}\]):(\d{1,5})')
MINER = re.compile(r'(xmrig|kinsing|kdevtmpfsi|minerd|cpuminer|xmr-stak|nbminer|t-rex|lolminer|phoenixminer|kthreaddk|dbused)',
                   re.I)
KTHREAD = re.compile(r'^(kworker|ksoftirqd|kthreadd|kswapd|migration/|rcu_|watchdog/|jbd2/|kcompactd|khugepaged|kauditd)')
TMP_DIRS = ('/tmp/', '/var/tmp/', '/dev/shm/')  # nosec B108 (folders watched, never written)
SSH_KEYS = ('permitrootlogin', 'passwordauthentication', 'pubkeyauthentication', 'authorizedkeysfile', 'port',
            'permitemptypasswords', 'allowusers', 'kbdinteractiveauthentication')
WATCH = ('passwd', 'group', 'crontab', 'ld.so.preload', 'ssh/sshd_config', 'sudoers')
WATCH_GLOBS = ('cron.d', 'systemd/system', 'sudoers.d', 'ssh/sshd_config.d')
ACTION_KEYS = {'v', 'action', 'node', 'nonce', 'issued', 'expires', 'sig'}
MAX_ACTION_S = 7 * 86400
SKEW_S = 900
OUTBOX_MAX = 500


def now():
    return time.time()


def iso(t=None):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now() if t is None else t))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def short(v, n=200):
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(v))[:n]


def write_private(path, data, mode=0o600):
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.replace(tmp, path)


def load_state():
    try:
        with open(os.path.join(DATA, 'state.json'), encoding='utf-8') as f:
            s = json.load(f)
            return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(s):
    write_private(os.path.join(DATA, 'state.json'), json.dumps(s, sort_keys=True).encode())


# ---------------------------------------------------------------- keys
def node_key():
    """This node's private key, made on first start (never leaves the node)."""
    p = os.path.join(DATA, 'node.key')
    try:
        with open(p, 'rb') as f:
            seed = f.read(33)
        if len(seed) == 32:
            return seed
    except OSError:
        pass
    seed = os.urandom(32)
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    write_private(p, seed)
    return seed


def fingerprint(pub):
    return hashlib.sha256(pub).hexdigest()[:16]


def _read_key(path):
    try:
        with open(path, encoding='ascii') as f:
            key = bytes.fromhex(f.read(200).strip())
        return key if len(key) == 32 else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def hub_key():
    """The hub's public key, pinned in APP_DATA the first time the app starts with one. A package
    that later brings another key is refused (None): a new hub key needs an admin on the node
    (remove APP_DATA/hub.pinned). Its fingerprint is in status.json, to compare with the hub's."""
    shipped = _read_key(HUB_PUB)
    pin = os.path.join(DATA, 'hub.pinned')
    pinned = _read_key(pin)
    if pinned is None and shipped is not None:
        os.makedirs(DATA, mode=0o700, exist_ok=True)
        write_private(pin, shipped.hex().encode() + b'\n', 0o600)
        return shipped
    if pinned is not None and shipped is not None and shipped != pinned:
        return None
    return pinned


# ---------------------------------------------------------------- what this node looks like
def read_text(rel, limit=262144):
    try:
        with open(os.path.join(ETC, rel), 'rb') as f:
            return f.read(limit).decode('utf-8', 'replace')
    except OSError:
        return None


def file_mark(rel):
    """The SHA-256 of a watched file, or its size and times when only root may read it."""
    p = os.path.join(ETC, rel)
    try:
        st = os.lstat(p)
    except OSError:
        return None
    try:
        with open(p, 'rb') as f:
            return 'sha256:' + hashlib.sha256(f.read(4 << 20)).hexdigest()
    except OSError:
        return 'stat:%d:%d:%d' % (st.st_size, int(st.st_mtime), st.st_ino)


def watched():
    marks = {}
    for rel in WATCH:
        m = file_mark(rel)
        if m:
            marks[rel] = m
    for d in WATCH_GLOBS:
        try:
            names = sorted(os.listdir(os.path.join(ETC, d)))[:500]
        except OSError:
            m = file_mark(d)                     # a folder only root may list: its size and times
            if m:
                marks[d + '/'] = m
            continue
        for n in names:
            rel = d + '/' + n
            try:
                regular = stat.S_ISREG(os.lstat(os.path.join(ETC, rel)).st_mode)
            except OSError:
                regular = False
            m = file_mark(rel) if regular else None
            if m:
                marks[rel] = m
    return marks


def ssh_settings():
    text = ''
    for rel in ['ssh/sshd_config'] + ['ssh/sshd_config.d/' + n for n in sorted(_listdir('ssh/sshd_config.d'))
                                      if n.endswith('.conf')]:
        text += (read_text(rel) or '') + '\n'
    seen = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and not parts[0].startswith('#'):
            k = parts[0].lower()
            if k == 'match':
                break                                # what follows applies to some connections only
            if k in SSH_KEYS and k not in seen:      # sshd takes the first value it reads
                seen[k] = short(parts[1], 120)
    return seen


def _listdir(rel):
    try:
        return os.listdir(os.path.join(ETC, rel))
    except OSError:
        return []


def login_users():
    out, roots = [], []
    for line in (read_text('passwd') or '').splitlines():
        f = line.split(':')
        if len(f) < 7:
            continue
        if f[2] == '0' and f[0] != 'root':
            roots.append(short(f[0], 32))
        if not f[6].endswith(('nologin', 'false', 'sync')):
            out.append(short(f[0], 32))
    return sorted(out), sorted(roots)


def listening():
    ports = set()
    for proto, fname, state in (('tcp', 'tcp', '0A'), ('tcp', 'tcp6', '0A'), ('udp', 'udp', '07'), ('udp', 'udp6', '07')):
        try:
            with open(os.path.join(PROC, 'net', fname), encoding='ascii', errors='replace') as f:
                rows = f.read(1 << 20).splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            cols = row.split()
            if len(cols) > 3 and cols[3] == state and ':' in cols[1]:
                try:
                    ports.add('%s/%d' % (proto, int(cols[1].rsplit(':', 1)[1], 16)))
                except ValueError:
                    continue
    return ports


def processes():
    """(pid, comm, argv0) of every process, from files anyone may read."""
    out = []
    for pid in os.listdir(PROC):
        if not pid.isdigit():
            continue
        try:
            with open(os.path.join(PROC, pid, 'comm'), encoding='utf-8', errors='replace') as f:
                comm = f.read(64).strip()
            with open(os.path.join(PROC, pid, 'cmdline'), 'rb') as f:
                argv0 = f.read(4096).split(b'\0')[0].decode('utf-8', 'replace')
        except OSError:
            continue
        out.append((pid, comm, argv0))
    return out


def check(s):
    """Findings since the baseline (the first run only records it)."""
    found, t = [], now()
    first = 'baseline' not in s
    base = s.setdefault('baseline', {})
    marks = watched()
    old = base.get('files', {})
    if not first:
        for rel in sorted(set(marks) | set(old)):
            if marks.get(rel) != old.get(rel):
                kind = 'sudoers' if rel.startswith('sudoers') else 'file_change'
                change = 'removed' if rel not in marks else 'added' if rel not in old else 'changed'
                found.append({'kind': kind, 'detail': {'file': short('/etc/' + rel, 120), 'change': change}})
    base['files'] = marks
    ssh = ssh_settings()
    if not first and ssh != base.get('ssh', {}):
        changed = sorted(k for k in set(ssh) | set(base.get('ssh', {})) if ssh.get(k) != base.get('ssh', {}).get(k))
        found.append({'kind': 'ssh_drift', 'detail': {'settings': ', '.join('%s=%s' % (k, ssh.get(k, '(unset)')) for k in changed)[:300]}})
    base['ssh'] = ssh
    users, roots = login_users()
    if not first:
        for u in sorted(set(users) - set(base.get('users', []))):
            found.append({'kind': 'user_new', 'detail': {'user': u}})
    for r in roots:
        if r not in base.get('roots', []):
            found.append({'kind': 'user_root', 'detail': {'user': r}})
    base['users'], base['roots'] = users, roots
    ports = listening()
    if not first:
        for p in sorted(ports - set(base.get('ports', []))):
            found.append({'kind': 'port_new', 'detail': {'port': p}})
    base['ports'] = sorted(ports | set(base.get('ports', [])))[-300:]
    seen = s.setdefault('seen', {})
    for pid, comm, argv0 in processes():
        kinds = []
        if argv0.startswith(TMP_DIRS):
            kinds.append('exec_tmp')
        if MINER.search(comm) or MINER.search(os.path.basename(argv0)):
            kinds.append('miner')
        if KTHREAD.match(comm) and argv0:
            kinds.append('kthread_name')
        for k in kinds:
            key = '%s:%s:%s' % (k, pid, argv0[:80])
            if key not in seen:
                seen[key] = t
                found.append({'kind': k, 'detail': {'pid': pid, 'comm': short(comm, 32), 'program': short(argv0, 160)}})
    for key in [k for k, v in seen.items() if t - v > 86400]:
        del seen[key]
    return found


# ---------------------------------------------------------------- reports for the hub
def report(seed, events, s):
    """One signed report into the outbox (only when there is something to say, and once a day anyway)."""
    if not events and now() - s.get('last_report', 0) < 86400:
        return None
    pub = ed25519.public_key(seed)
    s['seq'] = int(s.get('seq', 0)) + 1
    body = {'v': 1, 'node': fingerprint(pub), 'key': pub.hex(), 'label': short(socket.gethostname(), 63),
            'seq': s['seq'], 'at': iso(), 'agent': VERSION,
            'events': [dict(e, at=e.get('at') or iso()) for e in events[:100]]}
    body['sig'] = ed25519.sign(seed, canonical(body)).hex()
    out = os.path.join(DATA, 'outbox')
    os.makedirs(out, mode=0o700, exist_ok=True)
    name = '%012x-%s.json' % (int(now() * 1000), os.urandom(3).hex())
    write_private(os.path.join(out, name), canonical(body))
    have = sorted(n for n in os.listdir(out) if NAME.fullmatch(n))
    for n in have[:-OUTBOX_MAX]:                 # the hub has not collected for long: the oldest go
        try:
            os.remove(os.path.join(out, n))
        except OSError:
            pass
    s['last_report'] = now()
    return name


# ---------------------------------------------------------------- actions from the hub
def read_actions():
    """Every entry of the inbox, read without following a link, at most 4 KB, then removed."""
    d = os.path.join(DATA, 'inbox')
    out = []
    try:
        names = sorted(os.listdir(d))[:50]
    except OSError:
        return out
    for n in names:
        p = os.path.join(d, n)
        raw = None
        if NAME.fullmatch(n):
            try:
                fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
                try:
                    st = os.fstat(fd)
                    if stat.S_ISREG(st.st_mode) and st.st_size <= 4096:
                        raw = os.read(fd, 4097)
                finally:
                    os.close(fd)
            except OSError:
                raw = None
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                import shutil
                shutil.rmtree(p, ignore_errors=True)
            else:
                os.remove(p)
        except OSError:
            pass
        out.append((n, raw))
    return out


def check_action(raw, me, hub, s, t=None):
    """(action, None) for a valid signed action for this node, else (None, why)."""
    t = now() if t is None else t
    if hub is None:
        return None, 'no hub key'
    try:
        a = json.loads(raw.decode('utf-8'))
    except Exception:                            # RecursionError and anything else a hostile file can cause
        return None, 'not JSON'
    if not isinstance(a, dict) or set(a) != ACTION_KEYS:
        return None, 'not an action of the contract (fixed fields only)'
    if a['v'] != 1 or a['action'] not in ('quarantine', 'release'):
        return None, 'not a fixed action'
    if a['node'] != me:
        return None, 'for another node'
    if not isinstance(a['nonce'], str) or not re.fullmatch(r'[0-9a-f]{32}', a['nonce']):
        return None, 'bad nonce'
    if not all(isinstance(a[k], int) and not isinstance(a[k], bool) for k in ('issued', 'expires')):
        return None, 'bad times'
    if abs(a['issued'] - t) > SKEW_S:
        return None, 'not fresh'
    if a['action'] == 'quarantine' and not (t < a['expires'] <= a['issued'] + MAX_ACTION_S):
        return None, 'no end time, or longer than 7 days'
    if not isinstance(a['sig'], str) or not re.fullmatch(r'[0-9a-f]{128}', a['sig']):
        return None, 'bad signature'
    body = {k: v for k, v in a.items() if k != 'sig'}
    if not ed25519.verify(hub, canonical(body), bytes.fromhex(a['sig'])):
        return None, 'signature does not verify with the hub key'
    if a['nonce'] in s.get('nonces', {}):
        return None, 'replayed'
    if a['issued'] < s.get('last_issued', 0):
        return None, 'older than an action already taken'
    return a, None


def heartbeat_targets():
    """(address, port) of the heartbeat brokers, resolved now; anything odd is left out."""
    out = []
    for item in HEARTBEAT_HOSTS.replace(',', ' ').split()[:8]:
        m = HOSTPORT.fullmatch(item)
        if not m or not 0 < int(m.group(2)) < 65536:
            continue
        try:
            infos = socket.getaddrinfo(m.group(1).strip('[]'), None)
        except (OSError, UnicodeError):
            continue
        for info in infos[:8]:
            try:
                ip = ipaddress.ip_address(str(info[4][0]).split('%')[0])
                out.append((str(ipaddress.ip_address(int(ip)) if ip.version == 4 else ipaddress.IPv6Address(int(ip))),
                            int(m.group(2))))
            except ValueError:
                continue
    return sorted(set(out))


def vpn_peers():
    """The tailnet addresses still allowed over the VPN in a quarantine (VPN_ALLOW: the hub's and
    the admins'); empty: every peer on the VPN interface."""
    out = []
    for w in VPN_ALLOW.replace(',', ' ').split()[:16]:
        try:
            out.append(str(ipaddress.ip_network(w.split('%')[0], strict=False)))
        except ValueError:
            continue
    return out


def quarantine_rules(vpn, targets, until=None, peers=None):
    """The quarantine table (fixed text; the interface name and addresses are checked). Its first
    rule in every chain lets everything through once the end time has passed, so it ends even if
    the node guard is stopped or its state is lost."""
    vpn = vpn if IFACE.fullmatch(vpn or '') else 'tailscale0'
    peers = vpn_peers() if peers is None else peers
    hb = []
    for addr, port in targets:
        fam = 'ip' if ipaddress.ip_address(addr).version == 4 else 'ip6'
        hb.append('    %s daddr %s tcp dport %d accept' % (fam, addr, port))
        hb.append('    %s daddr %s udp dport %d accept' % (fam, addr, port))
    expire = ['    meta time >= %d accept' % int(until)] if until else []
    if peers:
        v4 = [p for p in peers if ':' not in p]
        v6 = [p for p in peers if ':' in p]
        vin = (['    iifname "%s" ip saddr { %s } accept' % (vpn, ', '.join(v4))] if v4 else []) + \
              (['    iifname "%s" ip6 saddr { %s } accept' % (vpn, ', '.join(v6))] if v6 else [])
        vout = (['    oifname "%s" ip daddr { %s } accept' % (vpn, ', '.join(v4))] if v4 else []) + \
               (['    oifname "%s" ip6 daddr { %s } accept' % (vpn, ', '.join(v6))] if v6 else [])
    else:
        vin, vout = ['    iifname "%s" accept' % vpn], ['    oifname "%s" accept' % vpn]
    return '\n'.join([
        'table inet %s {' % TABLE,
        '  chain input {',
        '    type filter hook input priority -10; policy drop;',
        *expire,
        '    iifname "lo" accept',
        *vin,
        '    ct state established,related accept',
        '    udp dport 41641 accept',
        '    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept',
        '  }',
        '  chain output {',
        '    type filter hook output priority -10; policy drop;',
        *expire,
        '    oifname "lo" accept',
        *vout,
        '    meta mark & 0x00ff0000 == 0x00080000 accept',
        '    udp dport 123 accept',
        '    udp dport { 67, 68 } accept',
        '    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept',
        *hb,
        '  }',
        '  chain forward {',
        '    type filter hook forward priority -10; policy drop;',
        *expire,
        '  }',
        '}',
    ]) + '\n'


def nft(text):
    try:
        r = subprocess.run([NFT, '-f', '-'], input=text, capture_output=True, text=True, timeout=30)
        return r.returncode == 0, (r.stderr or r.stdout).strip()[:200]
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)[:200]


def apply_quarantine(until):
    ok, msg = nft('table inet %s\ndelete table inet %s\n%s' % (TABLE, TABLE, quarantine_rules(VPN_IFACE, heartbeat_targets(),
                                                                                           until)))
    return ok, msg


def lift_quarantine():
    return nft('table inet %s\ndelete table inet %s\n' % (TABLE, TABLE))


def actions(s, me, hub, events):
    for name, raw in read_actions():
        a, why = check_action(raw, me, hub, s)
        if a is None:
            events.append({'kind': 'action_refused', 'detail': {'file': short(name, 40), 'reason': why}})
            continue
        nonces = s.setdefault('nonces', {})
        nonces[a['nonce']] = a['issued']
        for k in [k for k, v in nonces.items() if now() - v > MAX_ACTION_S + SKEW_S]:
            del nonces[k]
        s['last_issued'] = a['issued']
        if a['action'] == 'quarantine':
            # written down before the table goes in: a crash after it can never leave a quarantine
            # without its end time, or let the same action be taken twice
            s['quarantine'] = {'until': a['expires'], 'nonce': a['nonce'], 'since': int(now()),
                               'left_s': int(a['expires'] - now()), 'boot': boot_id(), 'until_boot': boottime() + a['expires'] - now()}
            save_state(s)
            ok, msg = apply_quarantine(a['expires'])
            if not ok:
                s.pop('quarantine', None)
            events.append({'kind': 'quarantine_applied' if ok else 'quarantine_failed',
                           'detail': {'until': iso(a['expires']), 'nonce': a['nonce'], 'error': '' if ok else msg}})
        else:
            s.pop('quarantine', None)
            save_state(s)
            ok, msg = lift_quarantine()
            events.append({'kind': 'quarantine_released', 'detail': {'by': 'hub', 'nonce': a['nonce'], 'error': '' if ok else msg}})


def keep_quarantine(s, events):
    """End a quarantine at its end time; put it back after a restart while it lasts."""
    q = s.get('quarantine')
    if not q:
        return
    if q.get('boot') != boot_id():
        # a reboot: the clock may be wrong (no RTC, no time source yet), so the time left is counted
        # from this boot, never more than was left before
        left = max(0.0, min(float(q.get('left_s', 0)), q.get('until', 0) - now()) if now() >= q.get('since', 0)
                   else float(q.get('left_s', 0)))
        q.update(boot=boot_id(), until_boot=boottime() + left)
    else:
        q['left_s'] = int(max(0.0, q.get('until_boot', 0) - boottime()))
    if now() >= q.get('until', 0) or boottime() >= q.get('until_boot', float('inf')):
        lift_quarantine()
        s.pop('quarantine', None)
        events.append({'kind': 'quarantine_released', 'detail': {'by': 'end time', 'nonce': q.get('nonce', '')}})
    else:
        try:
            ok = subprocess.run([NFT, 'list', 'table', 'inet', TABLE], capture_output=True, timeout=30).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if not ok:                               # gone (a reboot, a restart): put it back while it lasts
            apply_quarantine(q['until'])


def boot_id():
    try:
        with open(os.path.join(PROC, 'sys', 'kernel', 'random', 'boot_id'), encoding='ascii') as f:
            return f.read(64).strip()
    except OSError:
        return ''


def boottime():
    """Seconds since boot, counting suspend; never moves with the wall clock."""
    try:
        return time.clock_gettime(getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC))
    except (AttributeError, OSError):
        return time.monotonic()


def one_pass(seed, hub):
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(DATA, 'inbox'), mode=0o700, exist_ok=True)
    s = load_state()
    me = fingerprint(ed25519.public_key(seed))
    events = []
    actions(s, me, hub, events)
    keep_quarantine(s, events)
    if now() - s.get('last_check', 0) >= EVERY_S - 5:
        events += check(s)
        s['last_check'] = now()
    name = report(seed, events, s)
    s['last_pass'] = now()
    save_state(s)
    write_private(os.path.join(DATA, 'status.json'), json.dumps({
        'at': iso(), 'node': me, 'version': VERSION, 'hub_key': fingerprint(hub) if hub else None,
        'hub_key_problem': None if hub else 'no hub key, or the package brings another key than the one pinned',
        'events': len(events),
        'quarantine': ({'until': iso(s['quarantine']['until'])} if s.get('quarantine') else None),
        'report': name}).encode(), 0o644)
    return events


def main(argv):
    seed = node_key()
    if '--key' in argv:
        pub = ed25519.public_key(seed)
        print('%s %s' % (fingerprint(pub), pub.hex()))
        return 0
    if '--health' in argv:
        s = load_state()
        return 0 if now() - s.get('last_pass', 0) < 120 else 1
    hub = hub_key()
    if '--once' in argv:
        for e in one_pass(seed, hub):
            print('%s %s' % (e['kind'], json.dumps(e.get('detail', {}), sort_keys=True)))
        return 0
    while True:
        try:
            one_pass(seed, hub)
        except Exception as e:                   # never die on one bad pass; esapp watches the service
            print('node guard: pass failed: %s' % short(e), file=sys.stderr)
        time.sleep(15)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
