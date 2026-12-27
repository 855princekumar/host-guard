"""host-guard 0.8: the hub side of the node guard (docs/NODE-GUARD.md). Loaded like envelope.py;
every function takes the hostguard module as `hg`.

Nodes run the node guard (node/run.py, an EdgeShell app). EdgeShell collects each node's signed
reports over its own connection and leaves them in host-guard's node inbox, the way it leaves its
security events (a 0700 folder of EdgeShell's user, read without links, every entry removed). Each
report is checked against the node's own key (pinned the first time it is seen), its sequence
number and the contract, then its findings go into the ledger, where the correlation rules see them.

The only thing the hub sends a node is a quarantine or a release, signed with the hub's Ed25519
key (NODE_SIGNING_KEY in .env), for one node, with a nonce and an end time. EdgeShell carries it;
it cannot forge one. Quarantine is off until an admin switches it on (NODE_QUARANTINE=1), and
then only an admin on the console issues one: the rules recommend, they never act.

    hostguard nodes on|off|status|list|pubkey
    hostguard nodes trust FINGERPRINT | forget FINGERPRINT
    hostguard nodes quarantine FINGERPRINT --hours N --reason TEXT    (or --minutes N)
    hostguard nodes release FINGERPRINT
    hostguard nodes package DIR       the node app folder, with this hub's public key
"""
import hashlib
import json
import os
import re
import time

NODE_NAME = re.compile(r'[0-9a-f]{12}-[0-9a-f]{6}\.json')
FP = re.compile(r'[0-9a-f]{16}')
VALUE = re.compile(r'[A-Za-z0-9._:-]{1,64}')
LABEL = re.compile(r'[A-Za-z0-9._-]{1,63}')
REPORT_MAX = 65536
REPORT_AGE_S = 7 * 86400             # a report older than this is refused (a node reports at least daily)
UNTRUSTED_MAX = 200                  # keys waiting to be trusted, at most; trusted nodes are never pushed out
PINS_PER_HOUR = 20                   # new nodes pinned by themselves an hour, at most (NODE_TRUST=first)
EVENTS_PER_RUN = 2000                # node findings into the ledger a run, at most
REFUSED_PER_RUN = 20                 # refused-report lines a run, at most (the rest are counted)
REPORT_KEYS = {'v', 'node', 'key', 'label', 'seq', 'at', 'agent', 'events', 'sig'}
WRAP_KEYS = {'edgeshell_node', 'received', 'report'}
# kind -> the detail fields it may carry (anything else is left out)
NODE_KINDS = {
    'ssh_drift': ('settings',), 'user_new': ('user',), 'user_root': ('user',), 'sudoers': ('file', 'change'),
    'port_new': ('port',), 'exec_tmp': ('pid', 'comm', 'program'), 'miner': ('pid', 'comm', 'program'),
    'kthread_name': ('pid', 'comm', 'program'), 'file_change': ('file', 'change'),
    'action_refused': ('file', 'reason'), 'quarantine_applied': ('until', 'nonce', 'error'),
    'quarantine_failed': ('until', 'nonce', 'error'), 'quarantine_released': ('by', 'nonce', 'error'),
}
QUARANTINE_MAX_H = 7 * 24


def on(hg):
    return str(hg.C.get('NODE_GUARD', '0')).strip().lower() in ('1', 'on', 'yes', 'true')


def text(v, n=160):
    return re.sub(r'[^A-Za-z0-9 ._:/=,()@+#%-]', '', str(v))[:n]


_ED = []


def ed(hg):
    if not _ED:
        _ED.append(hg._lib('ed25519'))
    return _ED[0]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


# ---------------------------------------------------------------- reports from the nodes
def parse_report(hg, raw, nodes, t):
    """(events for the ledger, node fingerprint or None, why refused or None)."""
    try:
        w = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return [], None, 'not JSON'
    if not isinstance(w, dict) or set(w) - WRAP_KEYS or not isinstance(w.get('report'), dict):
        return [], None, 'not a report of the contract'
    es_node = w.get('edgeshell_node')
    es_node = es_node if isinstance(es_node, str) and VALUE.fullmatch(es_node) else ''
    r = w['report']
    if set(r) != REPORT_KEYS or r.get('v') != 1:
        return [], None, 'not a report of the contract'
    fp, key, label, seq, events = r['node'], r['key'], r['label'], r['seq'], r['events']
    if not (isinstance(fp, str) and FP.fullmatch(fp) and isinstance(key, str) and re.fullmatch(r'[0-9a-f]{64}', key)):
        return [], None, 'bad node key'
    pub = bytes.fromhex(key)
    if hashlib.sha256(pub).hexdigest()[:16] != fp:
        return [], None, 'the fingerprint is not of this key'
    if not isinstance(r['sig'], str) or not re.fullmatch(r'[0-9a-f]{128}', r['sig']):
        return [], fp, 'bad signature'
    body = {k: v for k, v in r.items() if k != 'sig'}
    if not ed(hg).verify(pub, canonical(body), bytes.fromhex(r['sig'])):
        return [], fp, 'the signature does not verify with the node key'
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        return [], fp, 'bad sequence number'
    if not isinstance(events, list) or len(events) > 100:
        return [], fp, 'bad events'
    label = label if isinstance(label, str) and LABEL.fullmatch(label) else ''
    at = report_time(r.get('at'))
    if at is None or at < t - REPORT_AGE_S or at > t + 900:
        return [], fp, 'the report is too old or from the future'
    n = nodes.get(fp)
    gone = nodes.setdefault('_gone', {})
    if n is None:
        if not es_node:
            return [], fp, 'a new node key without its EdgeShell node is not pinned'
        if len([k for k, v in nodes.items() if k != '_gone' and not v.get('trusted')]) >= UNTRUSTED_MAX:
            return [], fp, 'too many keys waiting; this one is not recorded'
        if any(v.get('edgeshell') == es_node and v.get('trusted') for k, v in nodes.items() if k != '_gone'):
            n = nodes[fp] = {'key': key, 'label': label, 'edgeshell': es_node, 'first': t, 'seq': 0, 'trusted': False,
                             'why': 'another key already speaks for this EdgeShell node'}
        else:
            n = nodes[fp] = {'key': key, 'label': label, 'edgeshell': es_node, 'first': t, 'seq': 0,
                             'trusted': str(hg.C.get('NODE_TRUST', 'first')) == 'first' and new_pins(nodes, t) < PINS_PER_HOUR}
        n['min_at'] = gone.pop(fp, 0)                  # a forgotten node never takes its old reports back
    if n.get('key') != key:
        return [], fp, 'the key changed'
    if es_node and es_node != n.get('edgeshell'):
        return [], fp, f'claims another EdgeShell node than the one it was pinned with ({n.get("edgeshell") or "?"})'
    if not n.get('trusted'):
        return [], fp, 'the node key is not trusted yet (hostguard nodes trust %s)' % fp
    if seq <= n.get('seq', 0) or at < n.get('min_at', 0):
        return [], fp, 'replayed or old report'
    n.update(seq=seq, last=t, min_at=at, label=label or n.get('label', ''), agent=text(r.get('agent', ''), 20))
    out = []
    for e in events:
        if not isinstance(e, dict) or e.get('kind') not in NODE_KINDS:
            continue
        det = e.get('detail') if isinstance(e.get('detail'), dict) else {}
        rec = {'src': 'node', 'kind': e['kind'], 'at': t, 'node': fp, 'edgeshell': n.get('edgeshell', ''),
               'label': n.get('label', '')}
        for f in NODE_KINDS[e['kind']]:
            if f in det and isinstance(det[f], (str, int)) and not isinstance(det[f], bool):
                rec[f] = text(det[f], 300 if f == 'settings' else 160)
        out.append(rec)
        if e['kind'] == 'quarantine_applied':
            n['quarantined'] = rec.get('until', '')
        elif e['kind'] == 'quarantine_released':
            n.pop('quarantined', None)
    return out, fp, None


def report_time(v):
    import datetime as dt
    if not isinstance(v, str) or len(v) > 25:
        return None
    try:
        return dt.datetime.strptime(v, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc).timestamp()
    except ValueError:
        return None


def new_pins(nodes, t):
    return sum(1 for k, v in nodes.items() if k != '_gone' and v.get('trusted') and t - v.get('first', 0) < 3600
               and not v.get('by_admin'))


def step(hg, env):
    """Bring the nodes' new reports into the ledger (NODE_GUARD=1)."""
    if not on(hg):
        return []
    envm = hg.envelope_module()
    try:
        uid = int(hg.C['EVENTS_UID'])
    except (TypeError, ValueError):
        return []
    raws, counts = envm.read_folder(hg, hg.C['NODE_INBOX'], uid, NODE_NAME, 200, REPORT_MAX)
    st = env.setdefault('nodes', {})
    if raws is False:
        st['refused_folder'] = f'{hg.C["NODE_INBOX"]} is not the 0700 folder of uid {uid}; nothing read'
        return []
    st.pop('refused_folder', None)
    if not raws:
        return []
    nodes = hg.load('nodes.json')
    t = time.time()
    out, refused, findings = [], 0, 0
    for raw in raws:
        evs, fp, why = parse_report(hg, raw, nodes, t)
        if why:
            st['refused'] = st.get('refused', 0) + 1
            refused += 1
            if refused <= REFUSED_PER_RUN:
                out.append({'src': 'node', 'kind': 'report_refused', 'at': t, 'node': fp or '', 'reason': text(why, 120)})
        room = EVENTS_PER_RUN - findings
        if len(evs) > room:
            st['cut'] = st.get('cut', 0) + len(evs) - max(room, 0)
            evs = evs[:max(room, 0)]
        findings += len(evs)
        out += evs
    st['read'] = st.get('read', 0) + len(raws)
    st['at'] = t
    waiting = sorted((k for k, v in nodes.items() if k != '_gone' and not v.get('trusted')),
                     key=lambda k: nodes[k].get('first', 0))
    for k in waiting[:max(0, len(waiting) - UNTRUSTED_MAX)]:    # only keys waiting are ever dropped
        del nodes[k]
    gone = nodes.get('_gone', {})
    for k in sorted(gone, key=gone.get)[:max(0, len(gone) - 5000)]:
        del gone[k]
    hg.save(nodes, 'nodes.json')
    return out


# ---------------------------------------------------------------- keys and actions
def hub_seed(hg):
    k = hg.C.get('NODE_SIGNING_KEY') or ''
    try:
        seed = bytes.fromhex(k)
    except ValueError:
        return None
    return seed if len(seed) == 32 else None


def hub_pub(hg):
    seed = hub_seed(hg)
    return ed(hg).public_key(seed).hex() if seed else ''


def sign_action(hg, action, fp, hours):
    """A signed fixed action for one node, written where EdgeShell picks it up. Returns the file."""
    seed = hub_seed(hg)
    if seed is None:
        raise ValueError('no hub key: sudo hostguard nodes on')
    t = int(time.time())
    a = {'v': 1, 'action': action, 'node': fp, 'nonce': os.urandom(16).hex(), 'issued': t,
         'expires': t + int(hours * 3600) if action == 'quarantine' else t}
    a['sig'] = ed(hg).sign(seed, canonical(a)).hex()
    d = hg.C['NODE_ACTIONS']
    os.makedirs(d, mode=0o700, exist_ok=True)
    uid = int(hg.C['EVENTS_UID'])
    name = f'{int(time.time() * 1000):012x}-{os.urandom(3).hex()}.json'
    tmp = os.path.join(d, '.' + name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    if os.geteuid() == 0:
        os.fchown(fd, uid, uid)          # EdgeShell's user reads and removes it; nobody else
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(canonical({'edgeshell_node': hg.load('nodes.json').get(fp, {}).get('edgeshell', ''), 'node': fp,
                           'action': a}).decode())
    os.replace(tmp, os.path.join(d, name))
    return os.path.join(d, name), a


def _arg(args, flag, default=None):
    if flag in args:
        i = args.index(flag)
        if i + 1 < len(args):
            return args[i + 1]
    return default


def cli(hg, args):
    sub = args[0] if args else 'status'
    nodes = hg.load('nodes.json')
    if sub == 'on':
        if not hub_seed(hg):
            hg.set_env('NODE_SIGNING_KEY', os.urandom(32).hex())
        os.makedirs(os.path.dirname(hg.C['NODE_INBOX'].rstrip('/')), mode=0o755, exist_ok=True)
        uid = int(hg.C['EVENTS_UID'])
        for folder in (hg.C['NODE_INBOX'], hg.C['NODE_ACTIONS']):
            if os.path.islink(folder):
                print(f'{folder} is a link: remove it first')
                return 2
            os.makedirs(folder, mode=0o700, exist_ok=True)
            os.chown(folder, uid, uid)
            os.chmod(folder, 0o700)
        inbox = hg.C['NODE_INBOX']
        hg.set_conf('NODE_GUARD', '1')
        print(f'node guard reports on: {inbox} (0700, uid {uid}). Hub public key (goes with the node app):\n{hub_pub(hg)}')
        return 0
    if sub == 'off':
        hg.set_conf('NODE_GUARD', '0')
        print('node guard reports off (nodes keep reporting into their outbox; nothing is read here)')
        return 0
    if sub == 'pubkey':
        print(hub_pub(hg) or 'no hub key yet: sudo hostguard nodes on')
        return 0
    if sub in ('trust', 'forget'):
        fp = args[1] if len(args) > 1 else ''
        if fp not in nodes or fp == '_gone':
            print('no such node (hostguard nodes list)')
            return 2
        if sub == 'trust':
            nodes[fp].update(trusted=True, by_admin=True)
            nodes[fp].pop('why', None)
        else:
            nodes.setdefault('_gone', {})[fp] = max(nodes[fp].get('min_at', 0), nodes[fp].get('last', 0))
            del nodes[fp]
        hg.save(nodes, 'nodes.json')
        hg.envelope_module().record(hg, 'hostguard', f'node_{sub}', node=fp, by='console')
        print(f'{fp}: {"trusted" if sub == "trust" else "forgotten (its next report is seen as a new node)"}')
        return 0
    if sub in ('quarantine', 'release'):
        fp = args[1] if len(args) > 1 else ''
        if not FP.fullmatch(fp) or fp not in nodes or not nodes[fp].get('trusted'):
            print('name a known node by its fingerprint (hostguard nodes list)')
            return 2
        if str(hg.C.get('NODE_QUARANTINE', '0')) != '1' and sub == 'quarantine':
            print('Quarantine is off (NODE_QUARANTINE=1 in guard.conf switches it on). Nothing sent.')
            return 2
        hours = 0.0
        if sub == 'quarantine':
            try:
                hours = float(_arg(args, '--hours', '0')) + float(_arg(args, '--minutes', '0')) / 60
            except ValueError:
                hours = 0.0
            if not 0 < hours <= QUARANTINE_MAX_H:
                print(f'give how long: --hours N (at most {QUARANTINE_MAX_H}) or --minutes N; it ends by itself then')
                return 2
        reason = text(_arg(args, '--reason', ''), 200)
        if sub == 'quarantine' and not reason:
            print('give a reason: --reason "what was seen"')
            return 2
        path, a = sign_action(hg, sub, fp, hours)
        n = nodes[fp]
        if sub == 'quarantine':                        # the hub's own record, not what the node says
            n['issued_quarantine'] = a['expires']
        else:
            n.pop('issued_quarantine', None)
        hg.save(nodes, 'nodes.json')
        hg.envelope_module().record(hg, 'hostguard', f'node_{sub}', node=fp, edgeshell=n.get('edgeshell', ''),
                                    until=a['expires'], reason=reason, by='console')
        who = f'{n.get("label") or fp} (EdgeShell node {n.get("edgeshell") or "?"}, key {fp})'
        if sub == 'quarantine':
            hg.mail(f'Node quarantined: {n.get("label") or fp}', f'An admin on the server quarantined {who} for {hours:g} hours: '
                    f'{reason}\n\nThe node lets through only the management VPN and the heartbeat until '
                    f'{hg.stamp(a["expires"])} or a release: sudo hostguard nodes release {fp}', level='critical',
                    category='Host change')
        else:
            hg.mail(f'Node released: {n.get("label") or fp}', f'An admin on the server released {who}.', level='alert',
                    category='Host change')
        print(f'{sub} for {fp} signed and left for EdgeShell to deliver: {path}')
        return 0
    if sub == 'package':
        dest = args[1] if len(args) > 1 else ''
        if not dest or not hub_seed(hg):
            print('hostguard nodes package DIR (after hostguard nodes on)')
            return 2
        return package(hg, dest)
    if sub == 'list':
        if not nodes:
            print('no node has reported yet')
        for fp, n in sorted(((k, v) for k, v in nodes.items() if k != '_gone'), key=lambda x: x[1].get('label', '')):
            print(f'{fp}  {n.get("label", ""):<20} EdgeShell {n.get("edgeshell") or "?":<12} '
                  f'{"trusted" if n.get("trusted") else "NOT trusted":<11} last {hg.stamp(n["last"]) if n.get("last") else "never"}'
                  + (f'  quarantine sent, until {hg.stamp(n["issued_quarantine"])}' if n.get('issued_quarantine') else '')
                  + (f'  the node says: quarantined until {n["quarantined"]}' if n.get('quarantined') else '')
                  + (f'  ({n["why"]})' if n.get('why') else ''))
        return 0
    env = hg.load('envelope.json').get('nodes', {})
    print(json.dumps({'NODE_GUARD': hg.C.get('NODE_GUARD'), 'NODE_QUARANTINE': hg.C.get('NODE_QUARANTINE'),
                      'inbox': hg.C['NODE_INBOX'], 'nodes': len(nodes), 'hub_key': bool(hub_seed(hg)), **env}, indent=1, default=str))
    return 0


def _write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def package(hg, dest):
    """The node app folder: run.py, ed25519.py, manifest.json and this hub's public key. Build
    the package with EdgeShell's own tool (esapp pack DIR), which checks it as a node will."""
    here = os.path.dirname(os.path.abspath(__file__))
    src = os.path.join(os.path.dirname(here), 'node') if os.path.isdir(os.path.join(os.path.dirname(here), 'node')) \
        else os.path.join(os.path.dirname(hg.C['SHIELD_PATH']), 'node')
    if os.path.lexists(dest):
        print(f'{dest} exists: give a new folder')
        return 2
    os.mkdir(dest, 0o700)                              # new and root's: nothing in it can be a planted link
    for f in ('run.py', 'ed25519.py', 'manifest.json'):
        with open(os.path.join(src, f), 'rb') as fh:
            data = fh.read()
        _write_new(os.path.join(dest, f), data)
    _write_new(os.path.join(dest, 'hub.pub'), (hub_pub(hg) + '\n').encode())
    print(f'node app folder ready: {dest}\nBuild it with EdgeShell: esapp pack {dest}')
    return 0
