#!/usr/bin/env python3
"""host-guard: install, upgrade, roll back and remove host-guard, with a manifest of every change.

    host-guard install --mail-to you@example.com [install options] [--with-panel] [--panel-port 8650]
    host-guard upgrade                 the version of this copy, with the options saved at install
    host-guard rollback [--to VERSION] undo the last install (or every install back to VERSION)
    host-guard uninstall [--purge] [--delete-backups]
    host-guard status | history | version
    host-guard update [check | list | apply [VERSION] | auto on|off [--delay-hours N] [--allow-major]
                       | pin VERSION | unpin]   newest or any published version, verified, health-checked,
                                                rolled back at once if unhealthy (docs/VERSIONS.md)
    host-guard report | test-mail | backup | restore-test | health | ...   (run by hostguard)

Common flags: --yes (no questions), --force (also undo files an admin changed since),
--allow-downgrade (install an older version over a newer one without asking).

Layout (one folder, nothing else is written by the manager):
    /opt/host-guard/releases/<version>/          the code of each installed version (3 kept)
    /opt/host-guard/current -> releases/<version>
    /opt/host-guard/history/NNNN-<action>-<version>/manifest.json   what that run changed
    /opt/host-guard/history/NNNN-.../files/      byte-for-byte copies of the files it replaced
    /opt/host-guard/state.json                   the installed version and the saved options

Rules
  * Before an install every file in the watched places is recorded (hash, mode, owner, link
    target) and copied; after it, whatever changed goes into the manifest. A file a package
    brought in belongs to that package and is left to dpkg.
  * An install that fails is undone at once, from its own manifest.
  * Rollback restores a file only while it still has the content that install wrote. A file
    an admin changed since is kept and reported (--force restores it anyway).
  * SSH and fail2ban settings are checked (sshd -t, fail2ban-client -t) before they apply;
    if a check fails, the rollback is reverted and nothing changes.
  * Never rolled back: /etc/host-guard (secrets and settings only move forward), the state
    and the backups. Packages are never removed by a rollback; uninstall --purge removes
    only the packages host-guard itself added, and only when nothing else needs them.
"""
import fcntl
import glob
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

ROOT = os.environ.get('HG_ROOT', '')           # a prefix for every system path (tests only)
BASE = ROOT + os.environ.get('HG_BASE', '/opt/host-guard')
ENGINE = '/usr/local/sbin/hostguard'
WRAPPER = '/usr/local/sbin/host-guard'
KEEP_RELEASES = 3
MAX_COPY = 8 * 1024 * 1024

# Where install.sh, the base hardening, an app's own hardening and the panel write.
WATCH_DIRS = ['/etc/ssh/sshd_config.d', '/etc/fail2ban/jail.d', '/etc/fail2ban/filter.d', '/etc/sysctl.d',
              '/etc/apt/apt.conf.d', '/etc/apt/sources.list.d', '/etc/apt/keyrings', '/etc/logrotate.d',
              '/etc/systemd/system', '/usr/local/sbin', '/usr/local/lib/host-guard', '/usr/local/lib/host-guard-panel',
              '/etc/host-guard-panel']
WATCH_GLOBS = ['/etc/systemd/system/*.wants']
WATCH_FILES = ['/etc/msmtprc', '/etc/docker/daemon.json']
NOT_TRACKED = {WRAPPER}                       # the manager itself only ever moves forward
DIRS = ['/etc/host-guard', '/var/lib/host-guard', '/var/backups/host-guard', '/var/lib/host-guard-panel',
        '/var/lib/host-guard-export', '/etc/host-guard-panel', '/usr/local/lib/host-guard-panel', '/usr/local/lib/host-guard',
        '/var/cache/host-guard', '/var/lib/host-guard-collect', '/var/lib/host-guard-events', '/var/lib/host-guard-nodes']
USERS = ['hgpanel', 'hostguard']
# 0.7, the security envelope: made at run time (by hostguard egress / edr / events / split), so no
# install manifest records them; undone with the install that brought the hostguard user
ENVELOPE_USER = 'hostguard'
ENVELOPE_DIRS = ['/var/lib/host-guard-collect', '/var/lib/host-guard-events', '/var/lib/host-guard-nodes']
ENVELOPE_FILES = ['/etc/audit/rules.d/host-guard.rules']
ENVELOPE_DROPINS = ['/etc/systemd/system/host-guard-feeds.service.d/50-host-guard-split.conf',
                    '/etc/systemd/system/host-guard-shield.service.d/50-host-guard-split.conf']
# What install.sh asks apt for; uninstall --purge considers these and their automatic dependencies.
KNOWN_PACKAGES = {'msmtp', 'msmtp-mta', 'unattended-upgrades', 'gnupg', 'lynis', 'curl', 'ca-certificates',
                  'iptables', 'openssl', 'fail2ban', 'python3-systemd', 'trivy'}
# Files an install made before the manager existed ("unversioned"), removed by uninstall.
LEGACY = ['/usr/local/sbin/hostguard', '/usr/local/sbin/host-guard-firewall', '/etc/sysctl.d/99-host-guard.conf',
          '/etc/apt/apt.conf.d/52host-guard-unattended', '/etc/ssh/sshd_config.d/01-host-guard.conf',
          '/etc/fail2ban/jail.d/host-guard.local', '/usr/local/lib/host-guard-panel/hgpanel.py',
          '/etc/host-guard-panel/panel.conf']

VALUE_FLAGS = {'--mail-to', '--mail-from', '--domain', '--stack-dir', '--edgeshell-dir', '--profile', '--web-logs',
               '--login-user', '--tz', '--report-time', '--maintenance', '--s3-bucket', '--s3-endpoint', '--region',
               '--smtp-file', '--smtp-host', '--smtp-port', '--admin-ip', '--lockdown', '--provider', '--monthly-price',
               '--currency'}
BOOL_FLAGS = {'--with-trivy', '--smtp-plain', '--no-base-hardening'}
RELEASE_FILES = ('VERSION', 'LICENSE', 'guard', 'panel', 'examples', 'node')
NOT_SAVED = {'--smtp-file', '--mail-to', '--mail-from', '--provider', '--monthly-price', '--currency'}   # one-off, or kept in guard.conf


class Fail(Exception):
    pass


class LockBusy(Fail):
    """Another manager run holds the lock: nothing was tried, nothing is wrong with the version."""



def say(msg):
    print(f'==> {msg}', flush=True)


def R(p):
    return ROOT + p


def unR(p):
    return p[len(ROOT):] if ROOT and p.startswith(ROOT) else p


# ---------------------------------------------------------------- commands on the system
def run(cmd, **kw):
    """Run a command; returns the exit code. Replaced in the tests."""
    try:
        # argument lists only, never a shell
        return subprocess.run(cmd, check=False, **kw).returncode  # nosec B603
    except FileNotFoundError:
        return 127


def run_out(cmd):
    try:
        p = subprocess.run(cmd, check=False, capture_output=True, text=True)  # nosec B603
        return p.returncode, p.stdout
    except FileNotFoundError:
        return 127, ''


def have(cmd):
    return shutil.which(cmd) is not None and not ROOT


def installed_packages():
    if not have('dpkg-query'):
        return set()
    rc, text = run_out(['dpkg-query', '-W', '-f=${db:Status-Abbrev} ${Package}\n'])
    return {line.split()[1] for line in text.splitlines() if line.startswith('ii') and len(line.split()) > 1}


def auto_packages():
    if not have('apt-mark'):
        return set()
    return set(run_out(['apt-mark', 'showauto'])[1].split())


def dpkg_owned(paths):
    if not paths or not have('dpkg-query'):
        return set()
    owned = set()
    for i in range(0, len(paths), 200):
        _, text = run_out(['dpkg-query', '-S', *paths[i:i + 200]])
        for line in text.splitlines():
            if ': ' in line and not line.startswith('diversion'):
                owned.add(line.split(': ', 1)[1].strip())
    return owned


def user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


# ---------------------------------------------------------------- versions
def parse_version(v):
    m = re.match(r'^v?(\d+)\.(\d+)\.(\d+)', v or '')
    return tuple(int(x) for x in m.groups()) if m else (-1,)


def read_version(payload):
    with open(os.path.join(payload, 'VERSION'), encoding='utf-8') as f:
        v = f.read().strip()
    if parse_version(v) == (-1,):
        raise Fail(f'{payload}/VERSION is not a version: {v!r}')
    return v


def find_payload():
    """The code this copy of the manager installs: bundled in the pip package, a git
    checkout, or (for the copy in /opt/host-guard) the installed release."""
    if os.environ.get('HG_PAYLOAD'):
        return os.environ['HG_PAYLOAD']
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, 'payload'), os.path.normpath(os.path.join(here, '..', '..'))):
        if os.path.isfile(os.path.join(cand, 'guard', 'install.sh')) and os.path.isfile(os.path.join(cand, 'VERSION')):
            return cand
    cur = os.path.join(BASE, 'current')
    if os.path.isdir(cur):
        return os.path.realpath(cur)
    raise Fail('cannot find the host-guard files next to this program')


def verify_payload(payload):
    """The files a pip install brought must still be exactly what the package's RECORD lists
    (SHA-256 of each), before anything of them runs as root: a file changed, missing or added
    after install, or any symbolic link in the payload, stops it. This catches accidents and
    changes by anyone who can write the install but is not root (pipx under /opt/pipx is
    root's, so an ordinary user cannot); root can change anything, this check included. A git
    checkout or the copy in /opt/host-guard is not a pip install and is not checked here.
    Returns the number of files checked."""
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.realpath(payload) != os.path.realpath(os.path.join(here, 'payload')):
        return 0
    import base64
    import csv
    import io
    site = os.path.dirname(here)
    infos = glob.glob(os.path.join(site, 'host_guard-*.dist-info', 'RECORD'))
    if len(infos) != 1:
        raise Fail(f'the host-guard package has {len(infos)} RECORD files next to it (expected one): reinstall it')
    want = {}
    for row in csv.reader(io.StringIO(open(infos[0], encoding='utf-8').read())):
        if row and row[0].startswith('host_guard/payload/') and row[1].startswith('sha256='):
            want[os.path.normpath(os.path.join(site, row[0]))] = row[1][7:]
    if not want:
        raise Fail(f'{infos[0]} lists no payload files: reinstall the package')
    bad = []
    for d, dirs, names in os.walk(payload):
        bad += [f'link: {os.path.join(d, x)}' for x in dirs + names if os.path.islink(os.path.join(d, x))]
        dirs[:] = [x for x in dirs if x != '__pycache__' and not os.path.islink(os.path.join(d, x))]
        bad += [f'added: {os.path.join(d, n)}' for n in names
                if os.path.normpath(os.path.join(d, n)) not in want and not os.path.islink(os.path.join(d, n))]
    for path_, value in sorted(want.items()):
        if os.path.islink(path_):
            continue                                       # reported above
        try:
            with open(path_, 'rb') as fh:
                got = base64.urlsafe_b64encode(hashlib.sha256(fh.read()).digest()).rstrip(b'=').decode()
        except OSError:
            bad.append(f'missing: {path_}')
            continue
        if got != value:
            bad.append(f'changed: {path_}')
    if bad:
        raise Fail('the installed host-guard package was changed after it was installed, so nothing of it runs:\n  '
                   + '\n  '.join(bad[:20]) + '\nReinstall it from PyPI:  sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin '
                   'pipx install --force host-guard')
    return len(want)


# ---------------------------------------------------------------- state and history
def load_state():
    try:
        with open(os.path.join(BASE, 'state.json'), encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_json(path, data):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def save_state(st):
    os.makedirs(BASE, exist_ok=True)
    save_json(os.path.join(BASE, 'state.json'), st)


def entries():
    """Every history entry, oldest first: (folder, manifest)."""
    out = []
    for d in sorted(glob.glob(os.path.join(BASE, 'history', '[0-9]' * 4 + '-*'))):
        try:
            with open(os.path.join(d, 'manifest.json'), encoding='utf-8') as f:
                out.append((d, json.load(f)))
        except (FileNotFoundError, ValueError):
            continue
    return out


def active_entries():
    return [(d, m) for d, m in entries() if m.get('status') == 'ok' and not m.get('undone')]


def installed_version(st):
    if st.get('version'):
        return st['version']
    return 'unversioned' if os.path.lexists(R(ENGINE)) else None


class Lock:
    """One install, rollback, uninstall or update at a time. Re-entrant within this process, so an
    update can hold it from its first check to its health check, across the install inside."""
    _depth = 0
    _f = None

    def __enter__(self):
        if Lock._depth:
            Lock._depth += 1
            return self
        if os.environ.get('HG_LOCK_HELD') == str(os.getppid()):
            Lock._depth = 1          # the manager that started this one holds it (update via pipx)
            return self
        os.makedirs(BASE, exist_ok=True)
        os.chmod(BASE, 0o700)
        f = open(os.path.join(BASE, '.lock'), 'w')
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            f.close()
            raise LockBusy('another host-guard install, rollback, uninstall or update is running') from None
        Lock._f, Lock._depth = f, 1
        return self

    def __exit__(self, *exc):
        Lock._depth -= 1
        if not Lock._depth and Lock._f is not None:
            Lock._f.close()
            Lock._f = None


def recover_interrupted():
    """An install stopped half-way (power cut, SIGKILL) left a manifest in 'running': work out
    what it changed from the snapshot it saved first, and undo it. Called under Lock."""
    for folder, m in entries():
        if m.get('status') != 'running' or m.get('undone'):
            continue
        say(f'{m["id"]} was interrupted: undoing what it changed')
        if isinstance(m.get('before_snapshot'), dict):
            after = snapshot(os.path.join(folder, 'after'))
            shutil.rmtree(os.path.join(folder, 'after'), ignore_errors=True)
            m['changes'] = diff(m['before_snapshot'], after)
            try:
                restored, _ = undo(folder, m, force=True)
                print(f'  {len(restored)} file(s) put back')
            except Fail as e:
                print(f'  not all of it could be undone: {e}')
        m.update({'status': 'failed', 'undone': time.time(), 'exit': 'interrupted'})
        save_json(os.path.join(folder, 'manifest.json'), m)


# ---------------------------------------------------------------- snapshots
def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 16), b''):
            h.update(block)
    return h.hexdigest()


def stat_entry(p):
    rp = R(p)
    try:
        st = os.lstat(rp)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if stat.S_ISLNK(st.st_mode):
        return {'type': 'link', 'target': os.readlink(rp)}
    if stat.S_ISREG(st.st_mode):
        return {'type': 'file', 'sha': sha256(rp), 'mode': st.st_mode & 0o7777, 'uid': st.st_uid,
                'gid': st.st_gid, 'size': st.st_size}
    return None


def same(a, b):
    if a is None or b is None:
        return a is b
    keys = ('type', 'target') if a['type'] == 'link' else ('type', 'sha', 'mode', 'uid', 'gid')
    return all(a.get(k) == b.get(k) for k in keys)


def watched_paths():
    found = set()
    dirs = list(WATCH_DIRS) + [unR(d) for g in WATCH_GLOBS for d in glob.glob(R(g))]
    for d in dirs:
        try:
            with os.scandir(R(d)) as it:
                for e in it:
                    if e.is_symlink() or e.is_file(follow_symlinks=False):
                        found.add(d.rstrip('/') + '/' + e.name)
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            continue
    found.update(p for p in WATCH_FILES if os.path.lexists(R(p)))
    return found - NOT_TRACKED


def copy_into(store, p):
    dst = os.path.join(store, p.lstrip('/'))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(R(p), dst)


def snapshot(store):
    """Every watched file now, with a copy of each (small) regular file in store."""
    snap = {}
    for p in sorted(watched_paths()):
        e = stat_entry(p)
        if e is None:
            continue
        if e['type'] == 'file' and e['size'] <= MAX_COPY:
            copy_into(store, p)
            e['copy'] = True
        snap[p] = e
    return snap


def system_facts():
    return {'packages': sorted(installed_packages()),
            'dirs': [d for d in DIRS if os.path.isdir(R(d))],
            'users': [u for u in USERS if user_exists(u)]}


def diff(before, after):
    """The changes between two snapshots; new files that belong to a package are left out."""
    changed = [p for p in sorted(set(before) | set(after)) if not same(before.get(p), after.get(p))]
    owned = dpkg_owned([p for p in changed if p not in before])
    return [{'path': p, 'before': before.get(p), 'after': after.get(p)}
            for p in changed if p in before or p not in owned]


# ---------------------------------------------------------------- applying and undoing
def put(p, meta, src):
    """Make path p look like meta (None: absent), the content coming from file src."""
    rp = R(p)
    if meta is None:
        if os.path.lexists(rp) and not os.path.isdir(rp) or os.path.islink(rp):
            os.unlink(rp)
        return
    os.makedirs(os.path.dirname(rp), exist_ok=True)
    tmp = rp + '.hg-tmp'
    if os.path.lexists(tmp):
        os.unlink(tmp)
    if meta['type'] == 'link':
        os.symlink(meta['target'], tmp)
    else:
        shutil.copyfile(src, tmp)
        os.chmod(tmp, meta['mode'])
        try:
            os.chown(tmp, meta['uid'], meta['gid'])
        except (PermissionError, OSError):
            pass
    os.replace(tmp, rp)


def checks(paths):
    """Settings checked before they apply. Returns (stop, warn): SSH settings sshd rejects
    stop everything (a lockout); fail2ban settings it rejects only warn, since fail2ban then
    stops protecting but nobody is locked out (stock fail2ban on Debian 12 is such a case:
    its sshd jail wants /var/log/auth.log, which a journald-only system does not have)."""
    stop, warn = [], []
    if any(p.startswith('/etc/ssh/') for p in paths) and have('sshd'):
        os.makedirs('/run/sshd', exist_ok=True)
        if run(['sshd', '-t']) != 0:
            stop.append('sshd -t rejected the SSH settings')
    if any(p.startswith('/etc/fail2ban/') for p in paths) and have('fail2ban-client'):
        if run(['fail2ban-client', '-t'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
            warn.append('fail2ban will not start with these settings (fail2ban-client -t), so it is not protecting '
                        'this server. As it was before host-guard: fix /etc/fail2ban/jail.d, or remove fail2ban '
                        '(uninstall --purge does when host-guard installed it)')
    return stop, warn


def unit_of(p):
    if p.startswith('/etc/systemd/system/'):
        name = os.path.basename(p)
        if name.endswith(('.service', '.timer', '.path', '.socket')):
            return name
    return None


def apply_effects(paths):
    """Make the running system follow the files: units, sysctl, sshd, fail2ban."""
    paths = list(paths)
    if any(p.startswith('/etc/systemd/system/') for p in paths):
        run(['systemctl', 'daemon-reload'])
        for u in sorted({unit_of(p) for p in paths} - {None}):
            if not os.path.exists(R('/etc/systemd/system/' + u)) and not glob.glob(R('/lib/systemd/system/' + u)):
                run(['systemctl', 'stop', u], stderr=subprocess.DEVNULL)
            elif u.endswith('.timer') or u == 'host-guard-panel.service':
                enabled = glob.glob(R('/etc/systemd/system/*.wants/' + u))
                run(['systemctl', 'restart' if enabled else 'stop', u], stderr=subprocess.DEVNULL)
    if any(p.startswith('/etc/sysctl.d/') for p in paths):
        run(['sysctl', '--system'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if any(p.startswith('/etc/ssh/') for p in paths):
        if run(['systemctl', 'reload', 'ssh'], stderr=subprocess.DEVNULL) != 0:
            run(['systemctl', 'reload', 'sshd'], stderr=subprocess.DEVNULL)
    if any(p.startswith('/etc/fail2ban/') for p in paths) and have('fail2ban-client'):
        run(['systemctl', 'restart', 'fail2ban'], stderr=subprocess.DEVNULL)


def undo(folder, manifest, force=False):
    """Put every file this entry changed back as it was before it. Returns (restored, kept):
    kept are files an admin changed since (left alone unless force). On a failed check
    the files are put back as they were and Fail is raised."""
    files = os.path.join(folder, 'files')
    plan, kept = [], []
    for ch in manifest['changes']:
        cur = stat_entry(ch['path'])
        if same(cur, ch['before']):
            continue
        if not same(cur, ch['after']) and not force:
            kept.append(ch['path'])
            continue
        if ch['before'] and ch['before']['type'] == 'file' and not ch['before'].get('copy'):
            kept.append(ch['path'] + ' (too large to have been copied)')
            continue
        plan.append((ch, cur))
    if not plan:
        return [], kept
    saved = os.path.join(folder, 'undo-' + time.strftime('%Y%m%d-%H%M%S'))
    for ch, cur in plan:
        if cur and cur['type'] == 'file':
            copy_into(saved, ch['path'])
    done = []
    try:
        for ch, cur in plan:
            put(ch['path'], ch['before'], os.path.join(files, ch['path'].lstrip('/')))
            done.append((ch, cur))
        bad, warn = checks([ch['path'] for ch, _ in plan])
        if bad:
            raise Fail('; '.join(bad))
        for w in warn:
            print(f'  WARNING: {w}')
    except Exception as e:
        for ch, cur in reversed(done):
            put(ch['path'], cur, os.path.join(saved, ch['path'].lstrip('/')))
        raise Fail(f'rollback stopped, nothing changed: {e}') from None
    apply_effects([ch['path'] for ch, _ in plan])
    return [ch['path'] for ch, _ in plan], kept


# ---------------------------------------------------------------- options
def read_kv(path):
    out = {}
    try:
        with open(R(path), encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    out[k.strip()] = v.strip()
    except (FileNotFoundError, PermissionError):
        pass
    return out


def parse_args(argv):
    """Split the command line into manager flags and install.sh options (checked here, so a
    typo stops before anything changes)."""
    mine = {'yes': False, 'force': False, 'allow_downgrade': False, 'with_panel': False, 'panel_port': None,
            'purge': False, 'delete_backups': False, 'to': None}
    opts, i = {}, 0
    while i < len(argv):
        a = argv[i]
        if a in ('--yes', '-y'):
            mine['yes'] = True
        elif a == '--force':
            mine['force'] = True
        elif a == '--allow-downgrade':
            mine['allow_downgrade'] = True
        elif a == '--with-panel':
            mine['with_panel'] = True
        elif a == '--purge':
            mine['purge'] = True
        elif a == '--delete-backups':
            mine['delete_backups'] = True
        elif a in ('--panel-port', '--to'):
            if i + 1 >= len(argv):
                raise Fail(f'{a} needs a value')
            mine[a[2:].replace('-', '_')] = argv[i + 1]
            i += 1
        elif a in VALUE_FLAGS:
            if i + 1 >= len(argv) or argv[i + 1].startswith('--'):
                raise Fail(f'{a} needs a value')
            opts['--stack-dir' if a == '--edgeshell-dir' else a] = argv[i + 1]
            i += 1
        elif a in BOOL_FLAGS:
            opts[a] = True
        else:
            raise Fail(f'unknown option {a} (see: host-guard --help)')
        i += 1
    if mine['panel_port'] is not None and not re.fullmatch(r'\d{2,5}', mine['panel_port']):
        raise Fail('--panel-port is a number')
    return mine, opts


def infer_options():
    """What an earlier install was given, read back from the files it wrote (for a server
    installed before the manager existed, or an option that was not saved)."""
    o = {}
    conf = read_kv('/etc/host-guard/guard.conf')
    if conf.get('LOGIN_USER'):
        o['--login-user'] = conf['LOGIN_USER']
    if conf.get('STACK_DIR'):
        o['--stack-dir'] = conf['STACK_DIR']
    try:
        with open(R('/etc/systemd/system/host-guard-report.timer'), encoding='utf-8') as f:
            m = re.search(r'^OnCalendar=\*-\*-\* (\d\d:\d\d):00 (\S+)$', f.read(), re.M)
        if m:
            o['--report-time'], o['--tz'] = m.group(1), m.group(2)
    except FileNotFoundError:
        pass
    try:
        with open(R('/etc/systemd/system/host-guard-patch-window.timer'), encoding='utf-8') as f:
            m = re.search(r'^OnCalendar=(.+) (\S+)$', f.read(), re.M)
        if m:
            o['--maintenance'] = m.group(1)
    except FileNotFoundError:
        pass
    try:
        with open(R('/etc/fail2ban/jail.d/host-guard.local'), encoding='utf-8') as f:
            jail = f.read()
        m = re.search(r'^logpath = (/\S+)/error\.log$', jail, re.M)
        if m:
            o['--web-logs'] = m.group(1)
        m = re.search(r'^ignoreip = (.*)$', jail, re.M)
        extra = [x for x in (m.group(1).split() if m else []) if x not in ('127.0.0.1/8', '::1', '172.16.0.0/12')]
        if extra:
            o['--admin-ip'] = extra[0]
    except FileNotFoundError:
        pass
    if os.path.lexists(R('/etc/apt/sources.list.d/trivy.list')):
        o['--with-trivy'] = True
    return o


def resolve_profile(value, payload):
    if not value or os.path.isabs(value):
        return value
    for base in (payload, os.getcwd()):           # the release's own examples first
        if os.path.isfile(os.path.join(base, value)):
            return os.path.join(base, value)
    return value


def options_for(st, given, payload):
    """install.sh options for this run: read back from the server, then the saved ones,
    then the ones given now. Recipients always come from guard.conf when not given (the
    panel can change them)."""
    o = infer_options()
    o.update(st.get('options', {}))
    o.update(given)
    conf = read_kv('/etc/host-guard/guard.conf')
    for flag, key in (('--mail-to', 'MAIL_TO'), ('--mail-from', 'MAIL_FROM')):
        if flag not in given and conf.get(key):
            o[flag] = conf[key]
    if '--profile' in o:
        o['--profile'] = resolve_profile(o['--profile'], payload)
    if '--login-user' not in o and os.environ.get('SUDO_USER') and os.environ['SUDO_USER'] != 'root':
        o['--login-user'] = os.environ['SUDO_USER']       # saved, so an upgrade never changes who may log in
    return o


def to_argv(o):
    argv = []
    for k in sorted(o):
        if o[k] is True:
            argv.append(k)
        elif o[k] not in (None, False, ''):
            argv += [k, str(o[k])]
    return argv


def known_options(o, payload):
    """For an older version: only the options its install.sh knows (a newer option it would
    refuse is left out, and said so)."""
    try:
        text = open(os.path.join(payload, 'guard', 'install.sh'), encoding='utf-8').read()
    except OSError:
        return o
    keep = {k: v for k, v in o.items() if re.search(r'(^|[\s|(])' + re.escape(k) + r'([)\s|=]|$)', text, re.M)}
    for k in sorted(set(o) - set(keep)):
        print(f'  left out for this older version (its install.sh does not know it): {k}')
    return keep


def saved_options(o, payload):
    keep = {k: v for k, v in o.items() if k not in NOT_SAVED}
    p = keep.get('--profile')
    if p and os.path.isabs(p) and p.startswith(os.path.abspath(payload) + os.sep):
        keep['--profile'] = os.path.relpath(p, payload)       # resolved against each release
    return keep


# ---------------------------------------------------------------- questions
def confirm(question, yes):
    if yes:
        return True
    if not sys.stdin.isatty():
        print(f'{question}\nNo terminal to ask on: add --yes to go ahead.')
        return False
    return input(f'{question} [y/N] ').strip().lower() in ('y', 'yes')


# ---------------------------------------------------------------- install, upgrade
def next_folder(action, version):
    os.makedirs(os.path.join(BASE, 'history'), exist_ok=True)
    n = len(glob.glob(os.path.join(BASE, 'history', '[0-9]' * 4 + '-*'))) + 1
    return os.path.join(BASE, 'history', f'{n:04d}-{action}-{version}')


def copy_release(payload, version):
    rel = os.path.join(BASE, 'releases', version)
    if os.path.realpath(payload) == os.path.realpath(rel):
        return rel
    tmp = rel + '.new'
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    for name in RELEASE_FILES:                  # what runs on a server, nothing else
        src = os.path.join(payload, name)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(tmp, name), ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'tests'))
        elif os.path.isfile(src):
            shutil.copyfile(src, os.path.join(tmp, name))
    shutil.rmtree(rel, ignore_errors=True)
    os.replace(tmp, rel)
    return rel


def point_current(version):
    cur = os.path.join(BASE, 'current')
    rel = os.path.join('releases', version)
    if not os.path.isdir(os.path.join(BASE, rel)):
        if os.path.lexists(cur):
            os.unlink(cur)
        return
    tmp = cur + '.new'
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(rel, tmp)
    os.replace(tmp, cur)


def prune_releases(keep_version):
    rels = sorted(glob.glob(os.path.join(BASE, 'releases', '*')), key=lambda d: parse_version(os.path.basename(d)))
    rels = [d for d in rels if not d.endswith('.new')]
    for d in rels[:-KEEP_RELEASES]:
        if os.path.basename(d) != keep_version:
            shutil.rmtree(d, ignore_errors=True)


def install_manager_copy(version, src=None):
    """Keep /opt/host-guard/manager.py (the newest manager seen) and a small command
    /usr/local/sbin/host-guard that prefers a pip-installed host-guard when there is one.
    `src` is the manager that came with the version being installed (an update), else this one."""
    me = os.path.abspath(src or __file__)
    dst = os.path.join(BASE, 'manager.py')
    old = load_state().get('manager_version')
    if me != dst and (not old or parse_version(version) >= parse_version(old)):
        shutil.copyfile(me, dst + '.new')
        os.chmod(dst + '.new', 0o600)                    # root only, like everything in /opt/host-guard
        os.replace(dst + '.new', dst)
    wrapper = ('#!/bin/sh\n# host-guard manager (not tracked by rollbacks). A pip-installed host-guard wins.\n'
               'for c in /usr/local/bin/host-guard /opt/pipx/bin/host-guard; do\n'
               '  [ -x "$c" ] && exec "$c" "$@"\ndone\n'
               f'exec /usr/bin/python3 -I {BASE[len(ROOT):]}/manager.py "$@"\n')
    os.makedirs(os.path.dirname(R(WRAPPER)), exist_ok=True)
    with open(R(WRAPPER) + '.new', 'w', encoding='utf-8') as f:
        f.write(wrapper)
    os.chmod(R(WRAPPER) + '.new', 0o700)                  # only root runs it (sudo host-guard)
    os.replace(R(WRAPPER) + '.new', R(WRAPPER))


def cmd_install(argv, upgrade=False, payload=None, manager_src=None):
    """`payload` and `manager_src`: a version fetched and verified by `host-guard update`."""
    mine, given = parse_args(argv)
    payload = payload or find_payload()
    checked = verify_payload(payload)
    if checked:
        say(f'package files intact: {checked} files match the package\'s SHA-256 record')
    new = read_version(payload)
    with Lock():
        recover_interrupted()
        st = load_state()
        cur = installed_version(st)
        if cur is None and upgrade:
            raise Fail('host-guard is not installed here: use host-guard install --mail-to ...')
        if cur is None and '--mail-to' not in given:
            raise Fail('--mail-to is required for a first install')
        if cur == 'unversioned':
            say('host-guard is installed here without the version manager: adopting it. Everything this run changes is '
                'recorded, so a rollback returns to exactly the setup there is now.')
            action = 'adopt'
        elif cur is None:
            action = 'install'
        elif parse_version(new) > parse_version(cur):
            action = 'upgrade'
        elif parse_version(new) == parse_version(cur):
            action = 'repair'
            say(f'{new} is installed already: applying it again (a repair)')
        else:
            action = 'downgrade'
            print(f'host-guard {cur} is installed; this is {new}, an older version.\n'
                  f'To go back to a version installed before, "host-guard rollback --to {new}" restores it exactly.')
            if not (mine['allow_downgrade'] or confirm(f'Install the older {new} over {cur} anyway?', mine['yes'])):
                raise Fail('nothing changed')
        with_panel = mine['with_panel'] or st.get('with_panel', False)
        port = mine['panel_port'] or st.get('panel_port') or '8650'

        say(f'{action}: host-guard {cur or "(none)"} -> {new}')
        rel = copy_release(payload, new)
        opts = options_for(st, given, rel)
        if action == 'downgrade':
            opts = known_options(opts, rel)
        folder = next_folder(action, new)
        os.makedirs(folder)
        say('recording the system before the change')
        before = snapshot(os.path.join(folder, 'files'))
        facts = system_facts()
        manifest = {'id': os.path.basename(folder), 'action': action, 'version': new, 'before_version': cur,
                    'started': time.time(), 'status': 'running', 'options': saved_options(opts, rel),
                    'with_panel': with_panel, 'before_snapshot': before}
        save_json(os.path.join(folder, 'manifest.json'), manifest)

        env = dict(os.environ)
        stopped = None
        try:
            rc = run(['bash', os.path.join(rel, 'guard', 'install.sh'), *to_argv(opts)], env=env)
            if rc == 0 and with_panel:
                say('panel')
                rc = run(['bash', os.path.join(rel, 'panel', 'install.sh'), '--port', str(port)], env=env)
        except (Exception, KeyboardInterrupt) as e:      # stopped (SIGTERM, Ctrl-C) or crashed half-way
            stopped, rc = e, 'stopped'

        after = snapshot(os.path.join(folder, 'after'))
        shutil.rmtree(os.path.join(folder, 'after'), ignore_errors=True)
        changes = diff(before, after)
        keep = {c['path'] for c in changes if c['before']}
        prune_copies(os.path.join(folder, 'files'), keep)
        facts_after = system_facts()
        manifest.update({
            'changes': changes, 'finished': time.time(),
            'packages_added': sorted(set(facts_after['packages']) - set(facts['packages'])),
            'dirs_created': sorted(set(facts_after['dirs']) - set(facts['dirs'])),
            'users_created': sorted(set(facts_after['users']) - set(facts['users']))})
        if rc != 0:
            say(f'the install failed (exit {rc}): undoing what it changed')
            restored, kept = undo(folder, manifest, force=True)
            if ENVELOPE_USER in manifest['users_created']:
                envelope_cleanup()
            manifest.update({'status': 'failed', 'undone': time.time(), 'exit': rc})
            save_json(os.path.join(folder, 'manifest.json'), manifest)
            added = ' '.join(manifest['packages_added'])
            print(f'  {len(restored)} file(s) put back; host-guard {cur or "(none)"} is as it was.'
                  + (f' Packages it added are kept: {added}' if added else ''))
            if stopped is not None:
                raise Fail(f'install stopped ({stopped.__class__.__name__}: {stopped}), rolled back (record: {folder})')
            raise Fail(f'install failed, rolled back (record: {folder})')
        manifest['status'] = 'ok'
        manifest.pop('before_snapshot', None)
        save_json(os.path.join(folder, 'manifest.json'), manifest)
        st = load_state()                        # what changed meanwhile (update auto, pin) is kept
        st.update({'version': new, 'installed_at': time.time(), 'options': manifest['options'],
                   'with_panel': with_panel, 'panel_port': port})
        point_current(new)
        prune_releases(new)
        install_manager_copy(new, manager_src)
        if parse_version(new) >= parse_version(st.get('manager_version') or '0.0.0'):
            st['manager_version'] = new
        save_state(st)
        say(f'host-guard {new} installed: {len(changes)} file(s) changed, recorded in {folder}')
        print('Roll back with: sudo host-guard rollback')


def prune_copies(store, keep):
    for dirpath, _, names in os.walk(store, topdown=False):
        for n in names:
            full = os.path.join(dirpath, n)
            if '/' + os.path.relpath(full, store).replace(os.sep, '/') not in keep:
                os.unlink(full)
        if dirpath != store and not os.listdir(dirpath):
            os.rmdir(dirpath)


# ---------------------------------------------------------------- rollback, uninstall
def report_undo(manifest, restored, kept):
    say(f'{manifest["id"]}: {len(restored)} file(s) put back')
    for p in kept:
        print(f'  kept (changed since {manifest["version"]} was installed; --force restores it): {p}')


def cmd_rollback(argv):
    mine, given = parse_args(argv)
    if given:
        raise Fail('rollback takes --to VERSION, --yes and --force only')
    with Lock():
        recover_interrupted()
        st = load_state()
        act = active_entries()
        if not act:
            raise Fail('nothing to roll back')
        steps = []
        for folder, m in reversed(act):
            steps.append((folder, m))
            if mine['to'] is None or m.get('before_version') == mine['to']:
                break
        target = steps[-1][1].get('before_version')
        if mine['to'] is not None and target != mine['to']:
            raise Fail(f'{mine["to"]} is not in the install history (see: host-guard history)')
        if target is None:
            raise Fail('that would remove host-guard altogether: use host-guard uninstall')
        print(f'Roll back host-guard {st.get("version")} -> {target}: undo '
              + ', '.join(m['id'] for _, m in steps) + '.')
        if not confirm('Go ahead?', mine['yes']):
            raise Fail('nothing changed')
        for folder, m in steps:
            restored, kept = undo(folder, m, mine['force'])
            m['undone'] = time.time()
            save_json(os.path.join(folder, 'manifest.json'), m)
            report_undo(m, restored, kept)
            if ENVELOPE_USER in m.get('users_created', []):
                envelope_cleanup()                    # back before 0.7: the envelope goes with it
        st = load_state()
        st['version'] = target if target != 'unversioned' else None
        prev = [m for _, m in active_entries()]
        st['options'] = prev[-1]['options'] if prev else st.get('options', {})
        if prev:
            st['with_panel'] = prev[-1].get('with_panel', False)
        point_current(target)
        save_state(st)
        say(f'host-guard is at {target} again')


def cmd_uninstall(argv):
    mine, given = parse_args(argv)
    if given:
        raise Fail('uninstall takes --purge, --delete-backups, --yes and --force only')
    with Lock():
        st = load_state()
        if installed_version(st) is None and not entries():
            raise Fail('host-guard is not installed here')
        backups = glob.glob(R('/var/backups/host-guard/*'))
        if mine['purge'] and backups and not mine['delete_backups']:
            raise Fail(f'--purge deletes /etc/host-guard/.env, the only copy of the backup passphrase, while '
                       f'{len(backups)} backup(s) exist. Copy them and the passphrase off the server first, then '
                       'add --delete-backups (or uninstall without --purge, which keeps both).')
        print('This removes host-guard: its timers, programs and the panel, and puts the SSH, fail2ban, sysctl and '
              'mail settings back as they were before host-guard was installed.\n'
              + ('It also deletes its settings, state, the packages it added'
                 + (' and the backups' if mine['delete_backups'] else '') + '.' if mine['purge'] else
                 'Kept: /etc/host-guard (settings, secrets), /var/lib/host-guard, /var/backups/host-guard.'))
        if not confirm('Remove host-guard?', mine['yes']):
            raise Fail('nothing changed')
        all_entries = entries()
        for folder, m in reversed(active_entries()):
            restored, kept = undo(folder, m, mine['force'])
            m['undone'] = time.time()
            save_json(os.path.join(folder, 'manifest.json'), m)
            report_undo(m, restored, kept)
        envelope_cleanup()
        sweep_legacy()
        if mine['purge']:
            purge(all_entries, mine['delete_backups'])
        for p in (R(WRAPPER),):
            if os.path.lexists(p):
                os.unlink(p)
        shutil.rmtree(os.path.join(BASE, 'releases'), ignore_errors=True)
        for p in ('current', 'manager.py', 'state.json'):
            if os.path.lexists(os.path.join(BASE, p)):
                os.unlink(os.path.join(BASE, p))
        if mine['purge']:
            shutil.rmtree(BASE, ignore_errors=True)
            say('host-guard removed completely')
        else:
            say(f'host-guard removed; the record of what it did stays in {unR(BASE)}/history')


def envelope_cleanup():
    """Take away what the 0.7 envelope made at run time: its nftables table, its auditd rules,
    the privilege-split drop-ins, the hostguard user and its folders. Each step is skipped when
    there is nothing to undo; none can lock anyone out (the table only ever adds limits)."""
    did = []
    if have('nft') and run(['nft', 'list', 'table', 'inet', 'host_guard'], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL) == 0:
        run(['nft', 'delete', 'table', 'inet', 'host_guard'])
        did.append('outbound table')
    for p in ENVELOPE_FILES:
        if os.path.lexists(R(p)):
            os.unlink(R(p))
            if have('augenrules'):
                run(['augenrules', '--load'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            did.append('auditd rules')
    drop = [p for p in ENVELOPE_DROPINS if os.path.lexists(R(p))]     # only its own; an admin's drop-ins stay
    for p in drop:
        os.unlink(R(p))
        try:
            os.rmdir(os.path.dirname(R(p)))                                 # only when nothing else is in it
        except OSError:
            pass
    if drop:
        run(['systemctl', 'daemon-reload'])
        did.append('privilege-split drop-ins')
    if user_exists(ENVELOPE_USER):
        run(['userdel', ENVELOPE_USER], stderr=subprocess.DEVNULL)
        did.append(f'user {ENVELOPE_USER}')
    for d in ENVELOPE_DIRS:
        if os.path.isdir(R(d)) and not os.path.islink(R(d)):
            shutil.rmtree(R(d), ignore_errors=True)
            did.append(d)
    if did:
        say('security envelope (0.7) removed: ' + ', '.join(did))


def sweep_legacy():
    """Files of an install made before the manager existed (nothing recorded them)."""
    paths = [p for p in LEGACY if os.path.lexists(R(p))]
    units = [unR(p) for p in glob.glob(R('/etc/systemd/system/host-guard-*'))]
    links = [unR(p) for p in glob.glob(R('/etc/systemd/system/*.wants/host-guard-*'))]
    for u in sorted({os.path.basename(p) for p in units}):
        run(['systemctl', 'disable', '--now', u], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gone = paths + units + links
    for p in gone:
        if os.path.isdir(R(p)) and not os.path.islink(R(p)):
            shutil.rmtree(R(p), ignore_errors=True)            # a drop-in folder (host-guard-*.service.d)
        elif os.path.lexists(R(p)):
            os.unlink(R(p))
    if gone:
        say(f'removed {len(gone)} file(s) from an install made before the version manager')
        apply_effects(gone)


def purge(all_entries, delete_backups):
    added = set()
    for _, m in all_entries:
        added |= set(m.get('packages_added', []))
    auto = auto_packages()
    pkgs = sorted(p for p in added & installed_packages()
                  if p in KNOWN_PACKAGES or (p in auto and not p.startswith('linux-')))
    if pkgs:
        rc, text = run_out(['apt-get', '-s', 'purge', *pkgs])
        would = set(re.findall(r'^Purg (\S+)', text, re.M))
        extra = sorted(would - set(pkgs))
        if rc != 0 or extra:
            print(f'  packages kept: removing them would also remove {" ".join(extra) or "something apt refused"}. '
                  f'Remove by hand if you are sure: apt-get purge {" ".join(pkgs)}')
        else:
            say(f'removing the packages host-guard added: {" ".join(pkgs)}')
            run(['apt-get', 'purge', '-y', '-qq', *pkgs], env=dict(os.environ, DEBIAN_FRONTEND='noninteractive'),
                stdout=subprocess.DEVNULL)
    users, dirs = set(), set()
    for _, m in all_entries:
        users |= set(m.get('users_created', []))
        dirs |= set(m.get('dirs_created', []))
    for u in sorted(users):
        if user_exists(u):
            run(['userdel', u], stderr=subprocess.DEVNULL)
    for d in sorted(dirs | {'/etc/host-guard', '/var/lib/host-guard', '/var/lib/host-guard-panel',
                            '/var/lib/host-guard-export', '/etc/host-guard-panel', '/usr/local/lib/host-guard-panel',
                            '/var/cache/host-guard', '/var/lib/host-guard-collect', '/var/lib/host-guard-events',
                            '/var/lib/host-guard-nodes',
                            '/usr/local/lib/host-guard'}):
        if d == '/var/backups/host-guard' and not delete_backups:
            continue
        shutil.rmtree(R(d), ignore_errors=True)
    if delete_backups:
        shutil.rmtree(R('/var/backups/host-guard'), ignore_errors=True)
    for p in ('/var/log/msmtp.log',):
        if os.path.lexists(R(p)):
            os.unlink(R(p))


# ---------------------------------------------------------------- status
def when(t):
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(t)) if t else '-'


def cmd_history(_argv):
    rows = entries()
    if not rows:
        print('no install history')
    for _, m in rows:
        state = 'undone ' + when(m['undone']) if m.get('undone') else m.get('status', '?')
        print(f'{m["id"]:<28} {when(m.get("started"))}  {m.get("before_version") or "(none)"} -> {m["version"]}  '
              f'{len(m.get("changes", []))} file(s)  {state}')


def cmd_status(_argv):
    st = load_state()
    v = installed_version(st)
    print(f'host-guard: {v or "not installed"}' + (f' (since {when(st.get("installed_at"))})' if st.get('installed_at') else ''))
    try:
        print(f'this copy of the manager carries: {read_version(find_payload())}')
    except Fail:
        pass
    act = active_entries()
    if act:
        print(f'rollback would undo: {act[-1][1]["id"]} (back to {act[-1][1].get("before_version") or "nothing"})')
    if v and v != 'unversioned':
        print(auto_line(st))
    if os.path.exists(R(ENGINE)) and not ROOT:
        sys.stdout.flush()
        run([R(ENGINE), 'status'])


def cmd_version(_argv):
    try:
        print(read_version(find_payload()))
    except Fail as e:
        print(e)


# ---------------------------------------------------------------- updates (0.9.0, docs/VERSIONS.md)
# `host-guard update ...` fetches any published version from PyPI itself and checks it against
# two independent sources before a byte of it runs: the file's SHA-256 must be the one PyPI
# publishes (with provenance naming this repository's release workflow) AND the one GitHub
# publishes for the same file attached to the release vX.Y.Z.
# Then the file hash, every file against the wheel's RECORD, and a pre-flight (every Python file
# compiles, every shell script parses). After the install a health check runs; a failure rolls
# the install back at once and marks the version bad, so automatic updates skip it.
PROJECT = 'host-guard'
REPO = '855princekumar/host-guard'
PUBLISH_WORKFLOW = 'release.yml'
_TEST_INDEX = os.environ.get('HG_TEST_INDEX') == '1'      # CI only: a local stand-in for PyPI and GitHub
PYPI = ((os.environ.get('HG_PYPI_URL') if _TEST_INDEX else None) or 'https://pypi.org').rstrip('/')
GITHUB_API = ((os.environ.get('HG_GITHUB_API') if _TEST_INDEX else None) or 'https://api.github.com').rstrip('/')
STABLE = re.compile(r'\d+\.\d+\.\d+')
MAX_JSON = 8 * 1024 * 1024
MAX_WHEEL = 25 * 1024 * 1024
MAX_UNPACKED = 120 * 1024 * 1024
KEEP_WHEELS = 4
AUTO_DEFAULTS = {'enabled': True, 'delay_hours': 24, 'allow_major': False}
PIPX_HOME = '/opt/pipx'
PIPX_BIN = '/usr/local/bin'
PIPX_VENV = PIPX_HOME + '/venvs/host-guard'
TIMERS = ('health', 'watch', 'feeds', 'shield', 'replies', 'scan', 'backup', 'restore-test', 'patch-window',
          'report', 'envelope', 'update')


def _allowed_url(url):
    import urllib.parse
    u = urllib.parse.urlsplit(url)
    if u.scheme == 'https' and u.hostname and not u.username and not u.password:
        return True
    return (os.environ.get('HG_TEST_INDEX') == '1' and u.scheme == 'http' and u.hostname == '127.0.0.1'
            and not u.username and not u.password)


def _fetch(url, limit=MAX_JSON, accept='application/json'):
    """GET over HTTPS (plain HTTP to 127.0.0.1 only for the CI index, HG_TEST_INDEX=1). Redirects
    must stay HTTPS and drop the GitHub token when they leave the host. Returns bytes. Any failure
    raises Fail: an update that cannot be checked does not happen."""
    import urllib.error
    import urllib.parse
    import urllib.request
    if not _allowed_url(url):
        raise Fail(f'refusing a non-HTTPS address: {url}')

    class SafeRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            if not _allowed_url(newurl):
                raise Fail(f'refusing a redirect to {newurl}')
            new = super().redirect_request(req, fp, code, msg, hdrs, newurl)
            if new is not None and urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
                for h in ('Authorization',):
                    new.headers.pop(h, None)
                    new.unredirected_hdrs.pop(h, None)
            return new
    headers = {'User-Agent': 'host-guard-updater', 'Accept': accept}
    if url.startswith(GITHUB_API + '/') and os.environ.get('HG_GITHUB_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['HG_GITHUB_TOKEN']
    opener = urllib.request.build_opener(SafeRedirect)
    try:
        with opener.open(urllib.request.Request(url, headers=headers), timeout=60) as r:  # nosec B310
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise Fail(f'{url}: HTTP {e.code}') from None
    except (urllib.error.URLError, OSError) as e:
        raise Fail(f'cannot reach {url.split("/")[2]}: {getattr(e, "reason", e)}') from None
    if len(data) > limit:
        raise Fail(f'{url}: answer larger than {limit // (1024 * 1024)} MB')
    return data


def _json(url):
    try:
        data = json.loads(_fetch(url))
    except ValueError:
        raise Fail(f'{url}: not JSON') from None
    if not isinstance(data, dict):
        raise Fail(f'{url}: not the expected answer')
    return data


def _iso_time(value):
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return 0.0


def pypi_releases():
    """{version: {filename, url, sha256, uploaded}} of every stable, not yanked release with
    exactly one wheel named the way this project names it."""
    data = _json(f'{PYPI}/pypi/{PROJECT}/json')
    out = {}
    releases = data.get('releases')
    if not isinstance(releases, dict):
        raise Fail('PyPI: no release list in the answer')
    for v, files in releases.items():
        if not STABLE.fullmatch(v) or not isinstance(files, list):
            continue
        files = [f for f in files if isinstance(f, dict)]
        name = f'host_guard-{v}-py3-none-any.whl'
        whl = [f for f in files if f.get('filename') == name and not f.get('yanked')]
        if len(whl) != 1 or not isinstance(whl[0].get('digests'), dict) or \
                not re.fullmatch(r'[0-9a-f]{64}', str(whl[0]['digests'].get('sha256', ''))):
            continue
        f = whl[0]
        out[v] = {'filename': name, 'url': f.get('url', ''), 'sha256': f['digests']['sha256'],
                  'uploaded': _iso_time(f.get('upload_time_iso_8601') or f.get('upload_time') or '')}
    return out


def check_provenance(v, info):
    """PyPI's provenance for this file: published by GitHub Actions from this repository's release
    workflow, and the attested subject is exactly this file name and SHA-256. (The record comes from
    PyPI and its signature is not verified here: the GitHub release is the independent second check.)"""
    import base64
    data = _json(f'{PYPI}/integrity/{PROJECT}/{v}/{info["filename"]}/provenance')
    for bundle in data.get('attestation_bundles') or []:
        if not isinstance(bundle, dict):
            continue
        pub = bundle.get('publisher') if isinstance(bundle.get('publisher'), dict) else {}
        if (pub.get('kind'), pub.get('repository'), pub.get('workflow')) != ('GitHub', REPO, PUBLISH_WORKFLOW):
            continue
        for att in bundle.get('attestations') or []:
            try:
                statement = json.loads(base64.b64decode(att['envelope']['statement']))
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if not isinstance(statement, dict):
                continue
            for subject in statement.get('subject') or []:
                if isinstance(subject, dict) and subject.get('name') == info['filename'] and \
                        (subject.get('digest') or {}).get('sha256') == info['sha256']:
                    return True
    raise Fail(f'{v}: PyPI has no provenance from {REPO} ({PUBLISH_WORKFLOW}) for this exact file')


def check_github_release(v, info):
    """The GitHub release vX.Y.Z is published and carries this exact file: GitHub's SHA-256 of the
    attached wheel (or the release's SHA256SUMS) must equal PyPI's. A second source for the bytes."""
    data = _json(f'{GITHUB_API}/repos/{REPO}/releases/tags/v{v}')
    if data.get('tag_name') != f'v{v}' or data.get('draft') or data.get('prerelease'):
        raise Fail(f'{v}: no published GitHub release v{v} in {REPO}')
    assets = [a for a in data.get('assets') or [] if isinstance(a, dict)]
    wheel = [a for a in assets if a.get('name') == info['filename']]
    if wheel and wheel[0].get('digest'):
        if wheel[0]['digest'] != 'sha256:' + info['sha256']:
            raise Fail(f'{v}: the wheel on GitHub has another SHA-256 than the one on PyPI')
        return True
    sums = [a for a in assets if a.get('name') == 'SHA256SUMS' and a.get('browser_download_url')]
    if sums:
        text = _fetch(sums[0]['browser_download_url'], 1024 * 1024, accept='application/octet-stream').decode('utf-8', 'replace')
        if re.search(rf'(?m)^{info["sha256"]}\s+\*?{re.escape(info["filename"])}\s*$', text):
            return True
        raise Fail(f'{v}: SHA256SUMS of the GitHub release does not list this file with PyPI\'s SHA-256')
    raise Fail(f'{v}: the GitHub release v{v} carries neither the wheel nor SHA256SUMS')


def safe_floor():
    """The oldest version still considered safe, if the latest GitHub release names one with a line
    'Do not go back below: X.Y.Z' in its notes (a version with a known hole stays out of reach)."""
    data = _json(f'{GITHUB_API}/repos/{REPO}/releases/latest')
    m = re.search(r'(?mi)^\W*do not go back below:?\s*v?(\d+\.\d+\.\d+)\b', str(data.get('body') or ''))
    return m.group(1) if m else None


def fetch_wheel(v, info):
    """The wheel in /opt/host-guard/wheels (root only), its SHA-256 checked against PyPI's."""
    store = os.path.join(BASE, 'wheels')
    os.makedirs(store, mode=0o700, exist_ok=True)
    path = os.path.join(store, info['filename'])
    if os.path.isfile(path) and sha256(path) == info['sha256']:
        return path
    data = _fetch(info['url'], MAX_WHEEL, accept='application/octet-stream')
    if hashlib.sha256(data).hexdigest() != info['sha256']:
        raise Fail(f'{v}: the downloaded file does not match the SHA-256 PyPI published; nothing changed')
    with open(path + '.part', 'wb') as f:
        f.write(data)
    os.chmod(path + '.part', 0o600)
    os.replace(path + '.part', path)
    for old in sorted(glob.glob(os.path.join(store, '*.whl')), key=os.path.getmtime)[:-KEEP_WHEELS]:
        if old != path:
            os.unlink(old)
    return path


def stage_wheel(v, wheel):
    """Unpack the payload and the manager of a verified wheel into /opt/host-guard/staging/<v>.
    Every file must be listed in the wheel's RECORD with its SHA-256; no links, no absolute or
    climbing paths, a size limit. Then the pre-flight. Returns (payload folder, manager.py)."""
    import base64
    import csv
    import io
    import zipfile
    dest = os.path.join(BASE, 'staging', v)
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, mode=0o700)
    record = f'host_guard-{v}.dist-info/RECORD'
    with zipfile.ZipFile(wheel) as z:
        infos = z.infolist()
        if sum(i.file_size for i in infos) > MAX_UNPACKED:
            raise Fail(f'{v}: the package unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB')
        names = {i.filename for i in infos}
        if record not in names:
            raise Fail(f'{v}: the package has no {record}')
        want = {}
        for row in csv.reader(io.StringIO(z.read(record).decode('utf-8'))):
            if len(row) >= 2 and row[1].startswith('sha256='):
                want[row[0]] = row[1][7:]
        ep = f'host_guard-{v}.dist-info/entry_points.txt'
        if ep in names:
            lines = [x.strip() for x in z.read(ep).decode('utf-8', 'replace').splitlines() if x.strip()]
            if lines != ['[console_scripts]', 'host-guard = host_guard.manager:main']:
                raise Fail(f'{v}: the package declares other commands than host-guard')
        missing = sorted(set(want) - names)
        if missing:
            raise Fail(f'{v}: files in the RECORD are missing from the package: {missing[:5]}')
        for i in infos:
            n = i.filename
            if n.startswith('/') or '\\' in n or '..' in n.split('/') or ':' in n.split('/')[0]:
                raise Fail(f'{v}: unsafe path in the package: {n!r}')
            if '.data/' in n:
                raise Fail(f'{v}: the package installs files outside its folder ({n})')
            if stat.S_ISLNK(i.external_attr >> 16):
                raise Fail(f'{v}: a link in the package: {n}')
            if n.endswith('/'):
                continue
            data = z.read(i)
            if n != record:
                got = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
                if want.get(n) != got:
                    raise Fail(f'{v}: {n} does not match the package RECORD')
            if n.startswith('host_guard/payload/'):
                out = os.path.join(dest, 'payload', *n[len('host_guard/payload/'):].split('/'))
            elif n == 'host_guard/manager.py':
                out = os.path.join(dest, 'manager.py')
            else:
                continue
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, 'wb') as f:
                f.write(data)
            os.chmod(out, 0o700 if (n.endswith('.sh') or (i.external_attr >> 16) & 0o111) else 0o600)
    payload = os.path.join(dest, 'payload')
    manager = os.path.join(dest, 'manager.py')
    if not os.path.isfile(manager) or not os.path.isfile(os.path.join(payload, 'guard', 'install.sh')):
        raise Fail(f'{v}: the package does not carry the manager and guard/install.sh')
    if read_version(payload) != v:
        raise Fail(f'{v}: the package says it is {read_version(payload)}')
    preflight(payload, manager)
    env = {k: x for k, x in os.environ.items() if not k.startswith('HG_')}
    try:
        out = subprocess.run([sys.executable, '-I', manager, 'version'], capture_output=True, text=True,
                             timeout=60, env=env, check=False).stdout.strip()   # nosec B603
    except (OSError, subprocess.SubprocessError) as e:
        out = str(e)
    if out != v:
        raise Fail(f'{v}: its manager does not start ({out[:120]!r}); nothing changed')
    return payload, manager


def preflight(payload, manager):
    """Every Python file compiles (compiled only, never run) and every shell script parses."""
    bad = []
    for d, dirs, files in os.walk(payload):
        dirs[:] = [x for x in dirs if x != '__pycache__']
        for n in files:
            p = os.path.join(d, n)
            if n.endswith('.py'):
                try:
                    compile(open(p, 'rb').read(), p, 'exec')
                except (SyntaxError, ValueError) as e:
                    bad.append(f'{p}: {e}')
            elif n.endswith('.sh') and run(['bash', '-n', p]) != 0:
                bad.append(f'{p}: does not parse')
    try:
        compile(open(manager, 'rb').read(), manager, 'exec')
    except (SyntaxError, ValueError) as e:
        bad.append(f'{manager}: {e}')
    if bad:
        raise Fail('pre-flight failed, nothing changed:\n  ' + '\n  '.join(bad[:10]))


def auto_settings(st):
    return dict(AUTO_DEFAULTS, **(st.get('auto_update') or {}))


def active_timers():
    if ROOT or not have('systemctl'):
        return []
    return [t for t in TIMERS if run(['systemctl', 'is-active', '--quiet', f'host-guard-{t}.timer']) == 0]


def health(timers_before):
    """Problems after an update (empty = healthy): the engine answers, SSH and fail2ban settings
    are valid, the login user may still log in, every timer that ran before and is still installed
    runs (an older version may not have some), and the panel runs if it is installed."""
    problems = []
    if not os.path.exists(R(ENGINE)):
        problems.append('the engine is missing')
    else:
        try:
            if run([R(ENGINE), 'status'], stdout=subprocess.DEVNULL, timeout=600) != 0:
                problems.append('hostguard status failed')
        except subprocess.TimeoutExpired:
            problems.append('hostguard status did not answer in 10 minutes')
    if have('sshd'):
        os.makedirs('/run/sshd', exist_ok=True)
        if run(['sshd', '-t']) != 0:
            problems.append('sshd -t failed')
        user = read_kv('/etc/host-guard/guard.conf').get('LOGIN_USER', '').strip()
        if user and re.fullmatch(r'[a-z_][a-z0-9_.-]{0,31}', user):
            rc, out = run_out(['sshd', '-T', '-C', f'user={user},host=localhost,addr=127.0.0.1'])
            allow = [w for line in out.splitlines() if line.lower().startswith('allowusers ')
                     for w in line.split()[1:]]
            if rc != 0:
                problems.append('sshd -T failed')
            elif allow and user not in allow:
                problems.append(f'{user} would no longer be allowed to log in over SSH')
    if have('fail2ban-client') and run(['fail2ban-client', '-t'], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL) != 0:
        problems.append('fail2ban-client -t failed')
    for t in timers_before:
        if os.path.exists(R(f'/etc/systemd/system/host-guard-{t}.timer')) and \
                run(['systemctl', 'is-active', '--quiet', f'host-guard-{t}.timer']) != 0:
            problems.append(f'host-guard-{t}.timer stopped')
    if load_state().get('with_panel') and have('systemctl') and \
            os.path.exists(R('/etc/systemd/system/host-guard-panel.service')) and \
            run(['systemctl', 'is-active', '--quiet', 'host-guard-panel']) != 0:
        problems.append('the panel is not running')
    return problems


def notify(ok, subject, body):
    """One mail through the engine (category Updates). An engine too old for it is skipped."""
    if ROOT or not os.path.exists(R(ENGINE)):
        return
    try:
        subprocess.run([R(ENGINE), 'notice', 'ok' if ok else 'failed', subject], input=body, text=True,
                       capture_output=True, timeout=120, check=False)  # nosec B603
    except (OSError, subprocess.SubprocessError):
        pass


def mark_bad(v, why, strike=False):
    """Skip v from now on. strike=True (an install that failed, maybe for a passing reason such as an
    apt lock): only the second failure marks it. Returns True when v is now marked."""
    st = load_state()
    if strike:
        n = st.setdefault('install_failures', {}).get(v, 0) + 1
        st['install_failures'][v] = n
        if n < 2:
            save_state(st)
            return False
    st.setdefault('bad_versions', {})[v] = {'at': time.time(), 'why': why[:400]}
    save_state(st)
    return True


def record_update(frm, to, result, how):
    st = load_state()
    st['last_update'] = {'at': time.time(), 'from': frm, 'to': to, 'result': result, 'how': how}
    save_state(st)


def pipx_managed():
    return not ROOT and os.path.isfile(PIPX_VENV + '/bin/host-guard') and have('pipx')


def manager_version():
    try:
        return read_version(find_payload())
    except Fail:
        return '0.0.0'


def series(v):
    """What 'the same major version' means: (1,) for 1.x.y; for 0.x.y the minor counts, (0, x)."""
    p = parse_version(v)
    return p[:1] if p[0] > 0 else p[:2]


def host_spread_hours(delay_hours=24):
    """Extra hours fixed for this server (from /etc/machine-id), so a fleet does not update in the
    same window: 0 to 23, and never more than the delay chosen (a delay of 0 means at once)."""
    try:
        mid = open(R('/etc/machine-id'), encoding='utf-8').read().strip()
    except OSError:
        mid = os.uname().nodename
    d = int(delay_hours)
    choices = 24 if d >= 24 else d + 1               # 0..23, or 0..delay below a day
    return int(hashlib.sha256(('host-guard-update:' + mid).encode()).hexdigest(), 16) % choices


def auto_candidate(st, releases, at=None):
    """(version or None, why) for an automatic update now."""
    at = time.time() if at is None else at
    cur = installed_version(st)
    if cur in (None, 'unversioned'):
        return None, 'host-guard is not installed by the version manager here'
    a = auto_settings(st)
    bad = st.get('bad_versions') or {}
    newer = sorted((v for v in releases if parse_version(v) > parse_version(cur)), key=parse_version, reverse=True)
    if not newer:
        return None, f'{cur} is the newest release'
    waiting = []
    for v in newer:
        if not a['allow_major'] and series(v) != series(cur):
            waiting.append(f'{v} is a new series (host-guard update apply {v}, or update auto --allow-major)')
            continue
        if v in bad:
            waiting.append(f'{v} failed here before and is skipped ({bad[v].get("why", "")[:80]})')
            continue
        uploaded = releases[v].get('uploaded') or 0
        if uploaded <= 0:
            waiting.append(f'{v} has no release time on PyPI and is not applied automatically')
            continue
        spread = host_spread_hours(a['delay_hours'])
        due = uploaded + (float(a['delay_hours']) + spread) * 3600
        if at < due:
            waiting.append(f'{v} waits until {when(due)} ({a["delay_hours"]} h after its release, '
                           f'plus {spread} h for this server)')
            continue
        return v, f'{v} is due'
    return None, '; '.join(waiting)


def refused(v, how, err):
    """A version that failed its checks: mailed when automatic (at most once a week per version)."""
    if how != 'auto':
        return
    st = load_state()
    seen = st.setdefault('refused', {})
    if time.time() - seen.get(v, 0) < 7 * 86400:
        return
    seen[v] = time.time()
    save_state(st)
    notify(False, f'host-guard update to {v} refused',
           f'The automatic update to {v} was refused before anything changed:\n\n{err}\n\n'
           'If this is not a network problem, the published release may not be genuine. Nothing will be '
           'installed until it passes. Check: sudo host-guard update')


def update_to(v, how, yes=False, pin=None, below_floor=False):
    """Move to version v (newer or older). how: manual | auto."""
    with Lock():
        recover_interrupted()
        st = load_state()
        cur = installed_version(st)
        if cur in (None, 'unversioned'):
            raise Fail('install host-guard with the version manager first (host-guard install ...)')
        if v == cur:
            say(f'host-guard {v} is installed already')
            return None
        try:
            releases = pypi_releases()
            if v not in releases:
                raise Fail(f'{v} is not a published stable version (see: host-guard update list)')
            info = releases[v]
            if parse_version(v) < parse_version(cur):
                floor = safe_floor()
                if floor and parse_version(v) < parse_version(floor) and not below_floor:
                    raise Fail(f'{v} is below {floor}, the oldest version the project still considers safe '
                               f'(the latest release notes say so). To go there anyway: --below-safe-version')
            say(f'checking {v}: PyPI provenance, GitHub release and its hash, file hash, package RECORD, pre-flight')
            check_provenance(v, info)
            check_github_release(v, info)
            wheel = fetch_wheel(v, info)
            payload, manager = stage_wheel(v, wheel)
        except Fail as e:
            refused(v, how, e)
            raise
        try:
            say(f'{v} verified: provenance from {REPO} ({PUBLISH_WORKFLOW}), the same SHA-256 on PyPI and on the '
                f'GitHub release v{v} ({info["sha256"][:16]}...)')
            if (st.get('bad_versions') or {}).get(v) and how == 'manual':
                print(f'note: {v} failed here before: {st["bad_versions"][v].get("why", "")}')
            older = parse_version(v) < parse_version(cur)
            if older:
                print(f'note: {v} is older than {cur}: it lacks every fix made since (see the CHANGELOG). '
                      'It will be pinned until: host-guard update unpin')
            if pin is None:
                pin = older
            if not confirm(f'{"Go back" if older else "Update"} from host-guard {cur} to {v}?', yes or how == 'auto'):
                raise Fail('nothing changed')
            if older and any(m.get('before_version') == v for _, m in active_entries()):
                say(f'{v} was installed here before: restoring it exactly from the record')
                timers = active_timers()
                cmd_rollback(['--to', v, '--yes'])
                return finish_update(v, cur, how, pin, timers, rolled_back=True)
            if parse_version(v) > parse_version(manager_version()) and pipx_managed():
                return via_new_manager(v, cur, how, pin, wheel, releases)
            return install_update(v, cur, how, pin, payload, manager)
        finally:
            shutil.rmtree(os.path.join(BASE, 'staging'), ignore_errors=True)


def via_new_manager(v, cur, how, pin, wheel, releases):
    """The manager moves to v first (pipx, from the verified file), then the new manager installs v.
    If that fails, the previous manager is put back from its own verified file."""
    prev = manager_version()
    prev_wheel = None
    if prev in releases:
        try:
            check_provenance(prev, releases[prev])
            check_github_release(prev, releases[prev])
            prev_wheel = fetch_wheel(prev, releases[prev])
        except Fail as e:
            print(f'note: the current manager {prev} could not be fetched to put back if needed: {e}')
    say(f'the manager moves to {v} first (pipx, from the verified file)')
    env = dict(os.environ, PIPX_HOME=PIPX_HOME, PIPX_BIN_DIR=PIPX_BIN)
    if run(['pipx', 'install', '--force', wheel], env=env, stdout=subprocess.DEVNULL) != 0:
        raise Fail(f'pipx could not install {v}; nothing else changed')
    rc = run([PIPX_BIN + '/host-guard', 'update', 'finish', v, '--from', cur, '--how', how]
             + (['--pin'] if pin else []), env={**os.environ, 'HG_LOCK_HELD': str(os.getpid())})
    if rc == 0:
        return None
    if prev_wheel and run(['pipx', 'install', '--force', prev_wheel], env=env, stdout=subprocess.DEVNULL) == 0:
        say(f'the manager is back on {prev}')
    st = load_state()
    if v not in (st.get('bad_versions') or {}) and (st.get('last_update') or {}).get('to') != v:
        mark_bad(v, f'the new manager failed (exit {rc})')
        record_update(cur, v, 'the new manager failed', how)
        notify(False, f'host-guard update to {v} failed',
               f'The manager of {v} failed (exit {rc}); the manager {prev} was put back and {cur} stays.\n'
               f'Automatic updates skip {v}.')
    raise Fail(f'the update to {v} did not complete (see above)')


def install_update(v, cur, how, pin, payload=None, manager=None):
    with Lock():
        timers = active_timers()
        try:
            cmd_install(['--yes', '--allow-downgrade'], upgrade=True, payload=payload, manager_src=manager)
        except LockBusy:
            raise
        except (Exception, KeyboardInterrupt) as e:
            marked = mark_bad(v, f'install failed: {e}', strike=True)
            record_update(cur, v, 'install failed, undone', how)
            notify(False, f'host-guard update to {v} failed and was undone',
                   f'The install of {v} failed and was undone at once; {cur} stays.\n\n{e}\n\n'
                   + (f'Automatic updates skip {v} from now on.' if marked
                      else 'The next daily run tries once more; a second failure skips this version.')
                   + '\nDetails: sudo host-guard history')
            raise Fail(f'install of {v} failed and was undone: {e}') from None
        return finish_update(v, cur, how, pin, timers)


def finish_update(v, cur, how, pin, timers, rolled_back=False):
    problems = health(timers)
    if problems:
        say('the health check failed after the update: ' + '; '.join(problems) + f'. Going back to {cur}')
        if rolled_back:
            raise Fail(f'{v} restored but unhealthy: ' + '; '.join(problems) + ' (see: host-guard status)')
        undo_error = None
        try:
            cmd_rollback(['--yes'])
        except (Exception, KeyboardInterrupt) as e:
            undo_error = e
        mark_bad(v, 'health: ' + '; '.join(problems))
        if undo_error is None:
            record_update(cur, v, 'unhealthy, rolled back', how)
            notify(False, f'host-guard update to {v} rolled back',
                   f'{v} installed, but the health check failed: ' + '; '.join(problems) +
                   f'.\nIt was rolled back at once; {cur} runs again.\n\nAutomatic updates skip {v}.')
            raise Fail(f'{v} was unhealthy and has been rolled back to {cur}')
        record_update(cur, v, 'unhealthy, rollback FAILED', how)
        notify(False, f'ACTION NEEDED: host-guard {v} unhealthy and the rollback failed',
               f'{v} installed, but the health check failed: ' + '; '.join(problems) +
               f'.\nThe rollback to {cur} failed too: {undo_error}\n\n'
               f'Log in and run: sudo host-guard status; sudo host-guard rollback --yes')
        raise Fail(f'{v} is unhealthy and the rollback failed: {undo_error}. Run: sudo host-guard rollback --yes')
    st = load_state()
    st['pinned'] = v if pin else None
    (st.get('bad_versions') or {}).pop(v, None)
    (st.get('install_failures') or {}).pop(v, None)
    save_state(st)
    record_update(cur, v, 'ok', how)
    say(f'host-guard {cur} -> {v}: healthy' + (f'; pinned to {v} (host-guard update unpin)' if pin else ''))
    notify(True, f'host-guard updated: {cur} -> {v}',
           f'host-guard moved from {cur} to {v} ({how}). Checks passed: provenance, the same SHA-256 on PyPI '
           f'and on the GitHub release, package RECORD, pre-flight, health after the install.\n\n'
           f'Back again: sudo host-guard update apply {cur}')
    return None


def cmd_update(argv):
    sub, rest = (argv[0], argv[1:]) if argv else ('check', [])
    if sub == 'check':
        return update_check()
    if sub == 'list':
        return update_list()
    if sub == 'apply':
        yes = '--yes' in rest or '-y' in rest
        vs = [a for a in rest if not a.startswith('-')]
        bad = [a for a in rest if a.startswith('-') and a not in ('--yes', '-y', '--below-safe-version')]
        if bad or len(vs) > 1 or (vs and not STABLE.fullmatch(vs[0])):
            raise Fail('host-guard update apply [VERSION] [--yes] [--below-safe-version]')
        with UpdateLock():
            if vs:
                return update_to(vs[0], 'manual', yes, pin=None, below_floor='--below-safe-version' in rest)
            releases = pypi_releases()
            newest = max(releases, key=parse_version) if releases else None
            cur = installed_version(load_state())
            if not newest:
                raise Fail('no release found on PyPI')
            if cur not in (None, 'unversioned') and parse_version(newest) <= parse_version(cur):
                say(f'host-guard {cur} is installed; the newest release is {newest}: nothing to update')
                return None
            return update_to(newest, 'manual', yes, pin=False)
    if sub == 'run':
        with UpdateLock():
            return update_run()
    if sub == 'finish':                    # the new manager, started by the old one (internal)
        v = rest[0] if rest else ''
        frm, how, pin, i = '?', 'manual', False, 1
        while i < len(rest):
            if rest[i] in ('--from', '--how') and i + 1 < len(rest):
                frm, how = (rest[i + 1], how) if rest[i] == '--from' else (frm, rest[i + 1])
                i += 2
            elif rest[i] == '--pin':
                pin, i = True, i + 1
            else:
                raise Fail(f'update finish: unknown {rest[i]}')
        if how not in ('manual', 'auto'):
            raise Fail('update finish: --how manual|auto')
        if read_version(find_payload()) != v:
            raise Fail(f'this manager carries {read_version(find_payload())}, not {v}')
        return install_update(v, frm, how, pin)
    if sub == 'auto':
        return update_auto(rest)
    if sub == 'pin':
        if not rest:
            raise Fail('host-guard update pin VERSION')
        st = load_state()
        st['pinned'] = rest[0]
        save_state(st)
        say(f'pinned to {rest[0]}: automatic updates wait until host-guard update unpin')
        return None
    if sub == 'unpin':
        st = load_state()
        st['pinned'] = None
        save_state(st)
        say('unpinned: automatic updates resume')
        return None
    raise Fail('host-guard update [check | list | apply [VERSION] | auto on|off [--delay-hours N] '
               '[--allow-major|--same-major] | pin VERSION | unpin | run]')


class UpdateLock:
    def __enter__(self):
        os.makedirs(BASE, exist_ok=True)
        self.f = open(os.path.join(BASE, '.update-lock'), 'w')
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Fail('another host-guard update is running') from None
        return self

    def __exit__(self, *exc):
        self.f.close()


def update_run():
    """What the daily timer runs."""
    st = load_state()
    a = auto_settings(st)
    if not a['enabled']:
        print('automatic updates are off (host-guard update auto on)')
        return None
    if st.get('pinned'):
        print(f'pinned to {st["pinned"]}: no automatic update (host-guard update unpin)')
        pinned_reminder(st)
        return None
    if (installed_version(st) or 'unversioned') == 'unversioned':
        print('host-guard is not installed by the version manager here: nothing to update')
        return None
    v, why = auto_candidate(st, pypi_releases())
    st = load_state()
    st['last_check'] = {'at': time.time(), 'result': why}
    save_state(st)
    if not v:
        print(why)
        return None
    return update_to(v, 'auto', yes=True, pin=False)


def pinned_reminder(st):
    """A pinned server is mailed once a week while newer releases exist, so it is not forgotten."""
    if time.time() - (st.get('pinned_reminder_at') or 0) < 7 * 86400:
        return
    try:
        newer = [v for v in pypi_releases() if parse_version(v) > parse_version(st['pinned'])]
    except Fail:
        return
    if not newer:
        return
    st = load_state()
    st['pinned_reminder_at'] = time.time()
    save_state(st)
    notify(True, f'host-guard is pinned to {st["pinned"]}; {len(newer)} newer release(s)',
           f'host-guard stays on {st["pinned"]} because it is pinned. Newer: {", ".join(sorted(newer, key=parse_version))}.'
           '\n\nUpdate: sudo host-guard update apply   or let automatic updates move again: sudo host-guard update unpin')


def update_auto(rest):
    st = load_state()
    a = auto_settings(st)
    i = 0
    if not rest:
        rest = ['status']
    while i < len(rest):
        x = rest[i]
        if x == 'on':
            a['enabled'] = True
        elif x == 'off':
            a['enabled'] = False
        elif x == '--allow-major':
            a['allow_major'] = True
        elif x == '--same-major':
            a['allow_major'] = False
        elif x == '--delay-hours' and i + 1 < len(rest) and re.fullmatch(r'\d{1,4}', rest[i + 1]):
            a['delay_hours'] = int(rest[i + 1])
            i += 1
        elif x != 'status':
            raise Fail(f'unknown: {x} (host-guard update auto on|off [--delay-hours N] [--allow-major|--same-major])')
        i += 1
    if rest != ['status']:
        st['auto_update'] = a
        save_state(st)
    print(auto_line(st if rest == ['status'] else dict(st, auto_update=a)))
    return None


def auto_line(st):
    a = auto_settings(st)
    if not a['enabled']:
        return 'automatic updates: off (host-guard update auto on)'
    return (f'automatic updates: on, {a["delay_hours"]} h after a release plus {host_spread_hours(a["delay_hours"])} '
            f'h for this server, {"any version" if a["allow_major"] else "same series only (1.x stays 1.x; 0.9.x stays 0.9.x)"}, '
            'checked daily at about 04:30' + (f'; pinned to {st["pinned"]}' if st.get('pinned') else ''))


def update_check():
    st = load_state()
    cur = installed_version(st)
    print(f'installed: {cur or "not installed"} (this manager carries {manager_version()})')
    print(auto_line(st))
    try:
        releases = pypi_releases()
    except Fail as e:
        raise Fail(f'cannot check for updates: {e}') from None
    if releases:
        newest = max(releases, key=parse_version)
        print(f'newest on PyPI: {newest} (released {when(releases[newest]["uploaded"])})')
        if cur and cur != 'unversioned' and parse_version(newest) > parse_version(cur):
            print('update now: sudo host-guard update apply')
    v, why = auto_candidate(st, releases)
    print(f'next automatic update: {v + " (on the next daily run)" if v else why}')
    for b, info in sorted((st.get('bad_versions') or {}).items()):
        print(f'skipped (failed here {when(info.get("at"))}): {b}: {info.get("why", "")[:100]}')
    if st.get('last_update'):
        u = st['last_update']
        print(f'last update: {u.get("from")} -> {u.get("to")}, {u.get("result")} ({u.get("how")}, {when(u.get("at"))})')
    return None


def update_list():
    st = load_state()
    cur = installed_version(st)
    releases = pypi_releases()
    before = {m.get('version') for _, m in entries() if m.get('status') == 'ok'}
    bad = st.get('bad_versions') or {}
    print(f'{"version":10} {"released":17} notes')
    for v in sorted(releases, key=parse_version, reverse=True):
        notes = []
        if v == cur:
            notes.append('installed')
        elif v in before:
            notes.append('installed here before (update apply restores it exactly)')
        if v in bad:
            notes.append('failed here, skipped by automatic updates')
        if st.get('pinned') == v:
            notes.append('pinned')
        print(f'{v:10} {when(releases[v]["uploaded"]):17} {", ".join(notes)}')
    print('switch to any of them: sudo host-guard update apply VERSION (older ones are pinned)')
    return None


ENGINE_COMMANDS = {'health', 'watch', 'feeds', 'scan', 'backup', 'restore-test', 'patch-window', 'report', 'cost',
                   'test-mail', 'unlock', 'export'}
COMMANDS = {'install': cmd_install, 'upgrade': lambda a: cmd_install(a, upgrade=True), 'rollback': cmd_rollback,
            'uninstall': cmd_uninstall, 'status': cmd_status, 'history': cmd_history, 'version': cmd_version, 'update': cmd_update}


def need_root():
    if not ROOT and os.geteuid() != 0:
        raise Fail('run as root: sudo host-guard ...')


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ('-h', '--help', 'help'):
        print(__doc__)
        return 0 if argv else 2
    if argv[0] in ('--version', '-V'):
        argv = ['version']
    cmd, rest = argv[0], argv[1:]

    def stop(signum, _frame):
        raise Fail(f'stopped by signal {signum}')
    if cmd in ('install', 'upgrade', 'rollback', 'update'):
        signal.signal(signal.SIGTERM, stop)
    try:
        if cmd in ENGINE_COMMANDS:
            need_root()
            if not os.path.exists(R(ENGINE)):
                raise Fail('host-guard is not installed here')
            os.execv(R(ENGINE), [ENGINE, cmd, *rest])
        if cmd not in COMMANDS:
            raise Fail(f'unknown command {cmd} (see: host-guard --help)')
        if cmd not in ('version', 'history'):
            need_root()
        COMMANDS[cmd](rest)
        return 0
    except Fail as e:
        print(f'host-guard: {e}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\ninterrupted', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
