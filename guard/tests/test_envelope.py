"""The 0.7 security envelope without root's real system: EdgeShell's spool read the strict way,
the hash-chained ledger and its seal, every correlation rule, outbound blocking (the nftables
text and what its sets saw), the behaviour checks on a fake /proc and on auditd records, the
privilege split, and that nothing changes after an upgrade while every part is off."""
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINUX = os.name != 'nt'
ROOT = LINUX and os.geteuid() == 0
pytestmark = pytest.mark.skipif(not LINUX, reason='the envelope runs on Linux')


@pytest.fixture
def hg(tmp_path, monkeypatch):
    sent = tmp_path / 'sent.txt'
    monkeypatch.setenv('HOSTGUARD_CONF', str(tmp_path / 'none.conf'))
    monkeypatch.setenv('HG_STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setenv('HG_MAIL_TO', 'ops@example.com')
    catcher = tmp_path / 'catch.py'
    catcher.write_text('import sys\n' f"open({str(sent)!r}, 'a', encoding='utf-8').write(sys.stdin.read())\n")
    monkeypatch.setenv('HG_NOTIFY_CMD', f'"{sys.executable}" "{catcher}"')
    monkeypatch.setenv('HG_SITE', 'test-host')
    monkeypatch.setenv('HG_CLOUD', 'other')
    monkeypatch.setenv('HG_PYCACHE', str(tmp_path / 'pycache'))
    spec = importlib.util.spec_from_file_location('hostguard', os.path.join(HERE, 'hostguard.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.SENT = sent
    mod.DMI = str(tmp_path / 'no-dmi')
    mod._public_names = lambda wait=3.0: []
    return mod


@pytest.fixture
def E(hg):
    return hg.envelope_module()


def mailed(hg):
    return hg.SENT.read_text(encoding='utf-8') if hg.SENT.exists() else ''


def ev(kind, **f):
    return {'at': time.time(), 'kind': kind, 'ip': f.pop('ip', '198.51.100.7'), **f}


# ---------------------------------------------------------------- nothing changes after an upgrade
def test_everything_is_off_after_an_upgrade_and_the_job_does_nothing(hg, E):
    assert not hg.envelope_on() and E.egress_mode(hg) == 'off' and not E.ledger_on(hg)
    assert E.run(hg) == 0
    assert not os.path.exists(os.path.join(hg.C['STATE_DIR'], 'envelope.json'))
    assert not os.path.exists(E.ledger_dir(hg))
    hg.mail('A test', 'body')                                       # no ledger line for host-guard's own mail
    assert not os.path.exists(E.ledger_dir(hg))
    assert E.report_lines(hg) == [] and E.export_part(hg) == {}
    for k, v in {'EVENTS': '0', 'LEDGER': '0', 'RULES': '0', 'EGRESS': 'off', 'EDR': '0', 'PRIV_SPLIT': '0'}.items():
        assert hg.DEFAULTS[k] == v


def test_the_cli_knows_every_envelope_command(hg):
    assert set(hg.ENVELOPE_CLI) >= {'envelope', 'ledger', 'events', 'egress', 'edr', 'rules', 'split', 'fetch-child'}
    r = subprocess.run([sys.executable, os.path.join(HERE, 'hostguard.py'), 'rules'], capture_output=True, text=True,
                       env=dict(os.environ, HOSTGUARD_CONF='/nonexistent', HG_STATE_DIR=str(hg.C['STATE_DIR'])))
    assert r.returncode == 0 and 'HG-001' in r.stdout and 'HG-040' in r.stdout


# ---------------------------------------------------------------- EdgeShell's events: the contract
@pytest.mark.parametrize('kind', sorted(__import__('itertools').chain(
    ['login_ok', 'login_fail', 'mfa_fail', 'mfa_ok', 'role_change', 'user_create', 'user_delete', 'user_lock',
     'token_create', 'token_revoke', 'token_new_ip', 'update_request', 'approval', 'terminal_open', 'node_command',
     'settings_change'])))
def test_every_kind_of_the_contract_is_accepted(E, kind):
    fields = {'user': 'a' * 64, 'method': 'password', 'target': 'b' * 64, 'role': 'admin', 'token': 'tok_1',
              'component': 'edgeshell', 'version': '1.30.0', 'node': 'node-17', 'key': 'smtp.host'}
    e, why = E.parse_event({'at': time.time(), 'kind': kind, 'ip': '203.0.113.5', **{k: fields[k] for k in E.KINDS[kind]}}, time.time())
    assert why is None and e['kind'] == kind and e['src'] == 'edgeshell'


@pytest.mark.parametrize('obj,why', [
    ({'kind': 'reboot', 'at': 1}, 'unknown kind'),
    ({'kind': 'login_ok', 'at': 1, 'user': 'a' * 64}, 'bad or stale time'),
    ({'kind': 'login_ok', 'at': 'yesterday', 'user': 'a' * 64}, 'bad or stale time'),
    ({'kind': 'login_ok', 'at': 'NOW', 'ip': '999.1.1.1'}, 'bad address'),
    ({'kind': 'login_ok', 'at': 'NOW', 'ip': ['1.2.3.4']}, 'bad address'),
    ({'kind': 'login_ok', 'at': 'NOW', 'user': 'alice; rm -rf /'}, 'bad field user'),
    ({'kind': 'login_ok', 'at': 'NOW', 'user': 'Alice Smith'}, 'bad field user'),
    ({'kind': 'node_command', 'at': 'NOW', 'node': '$(reboot)'}, 'bad field node'),
    ({'kind': 'update_request', 'at': 'NOW', 'version': '1.0\n2.0'}, 'bad field version'),
    ({'kind': 'login_ok', 'at': 'NOW', 'v': True}, 'bad field v'),
    (['not', 'an', 'object'], 'not an object'),
])
def test_forged_events_are_dropped_with_the_reason(E, obj, why):
    if isinstance(obj, dict) and obj.get('at') == 'NOW':
        obj['at'] = time.time()
    e, reason = E.parse_event(obj, time.time())
    assert e is None and reason == why


def test_times_iso_or_milliseconds_and_unknown_fields_are_left_out(E):
    t = time.time()
    iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
    e, _ = E.parse_event({'at': iso, 'kind': 'mfa_ok', 'user': 'f' * 64, 'cmd': 'id', 'ip': '::1'}, t)
    assert abs(e['at'] - int(t)) < 2 and 'cmd' not in e and e['_extra'] == 1 and e['ip'] == '::1'
    e, _ = E.parse_event({'at': int(t * 1000), 'kind': 'mfa_ok', 'id': 'ev-1', 'v': 1}, t)
    assert e and e['id'] == 'ev-1' and e['v'] == 1


# ---------------------------------------------------------------- the spool, read the strict way
def spool(hg, tmp_path, **conf):
    d = str(tmp_path / 'spool')
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    hg.C.update(dict({'EVENTS': '1', 'EVENTS_SPOOL': d, 'EVENTS_UID': str(os.getuid())}, **conf))
    return d


def N(i):
    """A file name as EdgeShell writes them: 12 hex digits of milliseconds, then 6 random hex."""
    return '%012x-%06x.json' % (1766800000000 + i, i)


def put(d, name, data):
    p = os.path.join(d, name)
    with open(p, 'w', encoding='utf-8') as f:
        f.write(data if isinstance(data, str) else json.dumps(data))
    return p


def ledger(hg, E):
    out = []
    for day in E.ledger_days(hg):
        out += E.ledger_lines(hg, day, 0)[1]
    return out


def test_a_good_event_reaches_the_ledger_and_its_file_is_removed(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    put(d, N(1), ev('login_ok', user='c' * 64, method='password'))
    assert E.run(hg) == 0
    rows = ledger(hg, E)
    assert [(r['src'], r['kind'], r['ip']) for r in rows] == [('edgeshell', 'login_ok', '198.51.100.7')]
    assert os.listdir(d) == []
    assert hg.load('envelope.json')['events']['read'] == 1


def test_oversized_badly_named_and_foreign_files_are_dropped_and_removed(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    put(d, N(1), json.dumps(ev('login_ok', user='c' * 64)) + ' ' * 5000)        # over 4 KB
    put(d, '../x.json'.replace('../', 'dots..'), ev('login_ok'))                     # not the name pattern
    put(d, 'note.txt', ev('login_ok'))
    put(d, N(2), '{not json')
    put(d, N(3), ev('shell_exec'))
    put(d, 'a.json', ev('login_ok'))                                             # not EdgeShell's name shape
    if ROOT:
        os.chown(put(d, N(4), ev('login_ok')), 12345, 12345)
    E.run(hg)
    assert ledger(hg, E) == [] and os.listdir(d) == []
    dropped = hg.load('envelope.json')['events']['dropped']
    assert dropped['not a small regular file of EdgeShell with the expected name'] >= 3
    assert dropped['not an object'] == 1 and dropped['unknown kind'] == 1


def test_links_in_the_spool_are_never_followed_and_are_removed(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    secret = tmp_path / 'secret.json'
    secret.write_text(json.dumps(ev('login_ok', user='d' * 64)))
    os.symlink(str(secret), os.path.join(d, N(1)))
    os.link(str(secret), os.path.join(d, N(2))) if os.stat(str(secret)).st_dev == os.stat(d).st_dev else None
    os.makedirs(os.path.join(d, N(3), 'inner'))
    put(os.path.join(d, N(3), 'inner'), N(4), ev('login_ok'))
    E.run(hg)
    assert ledger(hg, E) == [] and os.listdir(d) == [] and secret.exists()


def test_a_spool_that_is_a_link_or_not_0700_or_not_edgeshells_is_not_read(hg, E, tmp_path):
    real = spool(hg, tmp_path)
    put(real, N(1), ev('login_ok'))
    link = str(tmp_path / 'spool-link')
    os.symlink(real, link)
    hg.C['EVENTS_SPOOL'] = link
    E.run(hg)
    assert os.listdir(real) == [N(1)] and ledger(hg, E) == []
    hg.C['EVENTS_SPOOL'] = real
    os.chmod(real, 0o755)
    E.run(hg)
    assert os.listdir(real) == [N(1)] and 'not the 0700 folder' in hg.load('envelope.json')['events']['refused_folder']
    os.chmod(real, 0o700)
    hg.C['EVENTS_UID'] = str(os.getuid() + 4242)
    E.run(hg)
    assert os.listdir(real) == [N(1)]


def test_at_most_200_files_a_run_and_a_file_being_written_is_left(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    for i in range(230):
        put(d, N(i), ev('login_fail', user='e' * 64))
    put(d, '.' + N(999) + '.tmp', '{')                                   # being written
    E.run(hg)
    assert len(ledger(hg, E)) == 200 and len(os.listdir(d)) == 31
    assert hg.load('envelope.json')['events']['left'] == 30                     # the .tmp file is not counted


def test_a_dot_tmp_file_is_left_while_fresh_and_removed_when_stale(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    fresh = put(d, '.' + N(1) + '.tmp', '{"kind":')
    stale = put(d, '.' + N(2) + '.tmp', '{"kind":')
    os.utime(stale, (time.time() - 400, time.time() - 400))
    E.run(hg)
    assert os.listdir(d) == [os.path.basename(fresh)]


def test_an_event_exactly_as_edgeshell_writes_it(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    at = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    put(d, N(1), {'at': at, 'kind': 'approval', 'ip': '', 'user': '0123456789abcdef0123456789abcdef',
                  'component': 'edge-intelligence', 'version': ''})                        # a rollback: no version
    put(d, N(2), {'at': at, 'kind': 'node_command', 'ip': '198.51.100.3', 'user': '0123456789abcdef0123456789abcdef',
                  'node': 'site-a:node.07'})
    E.run(hg)
    rows = ledger(hg, E)
    assert [(r['kind'], r.get('node'), r.get('version')) for r in rows] == [('approval', None, None),
                                                                           ('node_command', 'site-a:node.07', None)]


def test_events_off_reads_nothing(hg, E, tmp_path):
    d = spool(hg, tmp_path, EVENTS='0', LEDGER='1')
    put(d, N(1), ev('login_ok'))
    E.run(hg)
    assert os.listdir(d) == [N(1)]


def test_events_on_makes_edgeshells_spool_folder_and_off_takes_it_away(hg, E, tmp_path, monkeypatch):
    target = tmp_path / 'events' / 'edgeshell'
    conf = tmp_path / 'guard.conf'
    monkeypatch.setattr(hg, 'CONF', str(conf))
    hg.C.update({'EVENTS_SPOOL': str(target), 'EVENTS_UID': str(os.getuid())})
    assert E.events_cmd(hg, ['on']) == 0
    assert oct(os.stat(target).st_mode & 0o777) == '0o700' and 'EVENTS=1' in conf.read_text()
    put(str(target), N(1), ev('login_ok'))
    assert E.events_cmd(hg, ['off']) == 0
    assert not target.exists() and 'EVENTS=0' in conf.read_text()


# ---------------------------------------------------------------- the ledger
def test_each_line_carries_the_hash_of_the_one_before_and_verify_finds_a_change(hg, E):
    hg.C['LEDGER'] = '1'
    E.append(hg, [{'src': 'sshd', 'kind': 'login_fail', 'ip': '203.0.113.9', 'user': 'root'} for _ in range(5)])
    day = E.utc_day()
    ok, n, final, msg = E.verify(hg, day)
    assert ok and n == 5 and len(final) == 64
    p = os.path.join(E.ledger_dir(hg), f'{day}.jsonl')
    lines = open(p, encoding='utf-8').read().splitlines()
    assert json.loads(lines[0])['prev'] == E.GENESIS
    assert all(json.loads(lines[i])['prev'] == E.line_hash(lines[i - 1]) for i in range(1, 5))
    assert oct(os.stat(p).st_mode & 0o777) == '0o600'
    lines[2] = lines[2].replace('203.0.113.9', '203.0.113.10')                # someone edits line 3
    open(p, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
    ok, n, _, msg = E.verify(hg, day)
    assert not ok and n == 4 and 'chain is broken' in msg
    assert E.ledger_cmd(hg, ['verify', day]) == 1


def test_a_removed_line_breaks_the_chain_and_a_cut_end_breaks_the_seal(hg, E, monkeypatch):
    hg.C['LEDGER'] = '1'
    E.append(hg, [{'src': 'hostguard', 'kind': 'mail', 'subject': f's{i}'} for i in range(4)])
    day = E.utc_day()
    p = os.path.join(E.ledger_dir(hg), f'{day}.jsonl')
    good = open(p, encoding='utf-8').read().splitlines()
    open(p, 'w', encoding='utf-8').write('\n'.join(good[:1] + good[2:]) + '\n')
    assert not E.verify(hg, day)[0]
    open(p, 'w', encoding='utf-8').write('\n'.join(good) + '\n')
    ok, n, final, _ = E.verify(hg, day)
    assert ok
    E._save_seals(hg, {day: {'hash': final, 'lines': n}})
    open(p, 'w', encoding='utf-8').write('\n'.join(good[:-1]) + '\n')          # the last line taken away
    ok, _, _, msg = E.verify(hg, day)
    assert not ok and 'does not end as sealed' in msg


def test_the_chain_goes_on_across_days_and_old_days_are_sealed_copied_and_pruned(hg, E, monkeypatch):
    hg.C.update({'LEDGER': '1', 'LEDGER_KEEP_DAYS': '90', 'S3_BUCKET': 'b'})
    days = {'d': '2026-01-01'}
    monkeypatch.setattr(E, 'utc_day', lambda t=None: days['d'] if t is None else time.strftime('%Y-%m-%d', time.gmtime(t)))
    E.append(hg, [{'src': 'sshd', 'kind': 'login_ok', 'ip': '203.0.113.1', 'user': 'ops'}])
    days['d'] = '2026-01-02'
    E.append(hg, [{'src': 'sshd', 'kind': 'login_ok', 'ip': '203.0.113.2', 'user': 'ops'}])
    first = open(os.path.join(E.ledger_dir(hg), '2026-01-01.jsonl'), 'rb').read().rstrip(b'\n')
    second = json.loads(open(os.path.join(E.ledger_dir(hg), '2026-01-02.jsonl'), encoding='utf-8').readline())
    assert second['prev'] == E.line_hash(first) and second['seq'] == 1
    puts = []
    monkeypatch.setattr(hg, 'remote', lambda m, name, body=b'', digest='': (puts.append((m, name, len(body), digest)), (200, {}, b''))[1])
    E.seal_step(hg, {})
    s = E.seals(hg)
    assert list(s) == ['2026-01-01'] and s['2026-01-01']['remote'] == 's3' and s['2026-01-01']['chain_ok']
    assert puts == [('PUT', 'ledger/2026-01-01.jsonl', len(first) + 1, __import__('hashlib').sha256(first + b'\n').hexdigest())]
    assert E.verify(hg, '2026-01-02')[0]
    days['d'] = '2026-06-01'                                                    # 90 days later: both go
    E.seal_step(hg, {})
    assert E.ledger_days(hg) == [] and E.seals(hg) == {}
    report = '\n'.join(E.report_lines(hg))
    assert 'Ledger seals' in report


def test_the_seal_is_in_the_daily_report(hg, E, monkeypatch):
    hg.C['LEDGER'] = '1'
    os.makedirs(E.ledger_dir(hg), exist_ok=True)
    E._save_seals(hg, {'2026-12-01': {'hash': 'ab' * 32, 'lines': 7, 'chain_ok': True, 'remote': 's3'}})
    lines = '\n'.join(E.report_lines(hg))
    assert 'ab' * 32 in lines and '7 lines' in lines and 'off-site: s3' in lines


def test_host_guards_own_mails_go_into_the_ledger_when_it_is_on(hg, E):
    hg.C['LEDGER'] = '1'
    hg.mail('Disk 95% full', 'details', level='alert')
    rows = ledger(hg, E)
    assert rows[-1]['src'] == 'hostguard' and rows[-1]['kind'] == 'mail' and 'Disk 95% full' in rows[-1]['subject']


def test_a_ledger_line_never_carries_control_characters(hg, E):
    hg.C['LEDGER'] = '1'
    E.append(hg, [{'src': 'sshd', 'kind': 'login_fail', 'user': 'x\nFAKE LINE\r\x1b[31m'}])
    raw = open(os.path.join(E.ledger_dir(hg), f'{E.utc_day()}.jsonl'), encoding='utf-8').read()
    assert raw.count('\n') == 1 and '\x1b' not in raw


# ---------------------------------------------------------------- log sources
def test_ssh_fail2ban_web_and_mqtt_lines_become_events(E):
    t = 1.0
    ssh = E.parse_ssh(['sshd[1]: Accepted publickey for ops from 203.0.113.4 port 5 ssh2',
                       'sshd[2]: Failed password for invalid user admin from 203.0.113.5 port 6 ssh2',
                       'sshd[3]: Invalid user oracle from 203.0.113.6 port 7'], t)
    assert [(e['kind'], e['ip'], e['user']) for e in ssh] == [('login_ok', '203.0.113.4', 'ops'),
                                                             ('login_fail', '203.0.113.5', 'admin'),
                                                             ('login_fail', '203.0.113.6', 'oracle')]
    assert E.parse_fail2ban(['2026-12-27 10:00:00,1 fail2ban.actions [9]: NOTICE  [sshd] Ban 203.0.113.7'], t)[0]['jail'] == 'sshd'
    web = E.parse_web(['203.0.113.8 - - [27/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 403 12 "-" "x"'] * 3, t)
    assert web == [{'src': 'nginx', 'kind': 'web_denied', 'at': t, 'ip': '203.0.113.8', 'count': 3}]
    mq = E.parse_mqtt(['1: New connection from 203.0.113.9:4000 on port 1883.', '1: Client <unknown> disconnected, not authorised.'], t)
    assert mq[0]['ip'] == '203.0.113.9'


def test_a_log_is_read_from_its_end_once_then_only_new_lines(hg, E, tmp_path):
    log = tmp_path / 'auth.log'
    log.write_text('old line\n')
    env = {}
    assert E.tail(hg, env, str(log)) == []
    with open(log, 'a') as f:
        f.write('new one\npartial')
    assert E.tail(hg, env, str(log)) == ['new one']
    log.write_text('rotated\n')
    assert E.tail(hg, env, str(log)) == ['rotated']


# ---------------------------------------------------------------- correlation rules: one case per rule
U, V, T = 'u' * 64, 'v' * 64, 't' * 64
A, B, X = '198.51.100.10', '198.51.100.20', '203.0.113.66'


def es(kind, **f):
    return {'src': 'edgeshell', 'kind': kind, 'at': time.time(), 'ip': f.pop('ip', A), **f}


def src(s, kind, **f):
    return {'src': s, 'kind': kind, 'at': time.time(), **f}


CASES = {
    'HG-001': [es('mfa_ok', user=U, ip=A)] + [es('mfa_fail', user=U, ip=B)] * 3
    + [es('mfa_ok', user=U, ip=B), es('role_change', user=U, target=V, role='admin')],
    'HG-002': [es('token_new_ip', user=U, token='t1')] + [es('node_command', user=U, node=f'n{i}') for i in range(3)],
    'HG-003': [es('login_ok', user=U, ip=A, role='admin'), es('login_ok', user=U, ip=B, role='admin')],
    'HG-004': [src('fail2ban', 'ban', ip=X, jail='sshd'), es('login_ok', user=U, ip=X)],
    'HG-005': [src('edr', 'service_shell', uid='33', exe='/usr/bin/dash'),
               src('egress', 'would_block', dst='192.0.2.50', port=4444, **{'from': 'host'})],
    'HG-006': [es('update_request', user=U, component='edgeshell', version='latest')],
    'HG-007': [es('login_fail', user=U, ip=X)] * 10,
    'HG-008': [es('login_fail', user=c * 64, ip=X) for c in 'abcde'],
    'HG-009': [es('login_fail', user=U, ip=f'198.51.100.{i}') for i in range(1, 6)],
    'HG-010': [es('mfa_fail', user=U)] * 5,
    'HG-011': [es('login_ok', user=U, ip=A), es('login_ok', user=U, ip=B), es('role_change', user=U, target=V, role='user')],
    'HG-012': [es('user_create', user=U, target=T, role='user'), es('role_change', user=U, target=T, role='admin')],
    'HG-013': [es('user_delete', user=U, target=c * 64, role='user') for c in 'abc'],
    'HG-014': [es('login_ok', user=U, ip=A), es('token_create', user=U, ip=B, token='t9')],
    'HG-015': [es('node_command', user=U, node=f'n{i}') for i in range(10)],
    'HG-016': [es('terminal_open', user=U, node=f'n{i}') for i in range(5)],
    'HG-017': [es('login_ok', user=U, ip=A), es('login_ok', user=U, ip=B), es('settings_change', user=U, key='smtp.host')],
    'HG-018': [es('update_request', user=U, component='edgeshell', version='1.30.0'),
               es('approval', user=U, component='edgeshell', version='1.30.0')],
    'HG-019': [src('fail2ban', 'ban', ip=X, jail='recidive'), src('sshd', 'login_ok', ip=X, user='ops')],
    'HG-020': [src('sshd', 'login_fail', ip=f'203.0.113.{i}', user='root') for i in range(20)],
    'HG-021': [src('sshd', 'login_ok', ip=A, user='ops'), src('sshd', 'login_ok', ip=B, user='ops')],
    'HG-022': [src('mqtt', 'auth_fail', ip=X)] * 10,
    'HG-023': [src('egress', 'would_block', dst=f'192.0.2.{i}', port=443, **{'from': 'host'}) for i in range(10)],
    'HG-024': [src('net', 'port_probe', ip=X, ports=12)],
    'HG-025': [src('edr', 'exec_tmp', exe='/tmp/.x/miner', uid='0', via='auditd')],
    'HG-026': [src('edr', 'kthread_imitation', exe='/usr/local/bin/kworker-helper', comm='kworker-helper')],
    'HG-027': [src('edr', 'ptrace', exe='/usr/bin/python3', pid='100', tracer_pid='200')],
    'HG-028': [src('edr', 'listen_new', port='tcp/4444')],
    'HG-029': [src('edr', 'service_shell', uid='33', exe='/usr/bin/dash')],
    'HG-030': [src('nginx', 'web_denied', ip=X, count=31)],
    # 0.8: the node guard
    'HG-031': [src('node', 'ssh_drift', node='a' * 16, settings='permitrootlogin=yes')],
    'HG-032': [src('node', 'user_new', node='a' * 16, user='support')],
    'HG-033': [src('node', 'sudoers', node='a' * 16, file='/etc/sudoers.d/zz', change='added')],
    'HG-034': [src('node', 'port_new', node='a' * 16, port='tcp/4444')],
    'HG-035': [src('node', 'miner', node='a' * 16, program='/tmp/xmrig')],
    'HG-036': [src('node', 'file_change', node='a' * 16, file='/etc/crontab', change='changed')],
    'HG-037': [src('node', 'user_new', node=c * 16, user='support') for c in 'abc'],
    'HG-038': [src('node', 'report_refused', node='a' * 16, reason='replayed or old report')],
    'HG-039': [src('node', 'action_refused', node='a' * 16, reason='signature does not verify with the hub key')],
    'HG-040': [src('node', 'exec_tmp', node='a' * 16, program='/tmp/x'), src('node', 'user_root', node='a' * 16, user='toor')],
}


def test_every_rule_has_a_case_a_level_and_attack_ids(E):
    assert set(CASES) == E.RULE_IDS and len(E.RULES) >= 40
    for r in E.RULES:
        assert r['level'] in ('Low', 'Moderate', 'Critical') and r['attack']
        assert all(__import__('re').fullmatch(r'T\d{4}(\.\d{3})?', a) for a in r['attack'])
        assert r['shape'] in ('threshold', 'sequence', 'new_value')
    assert {r['shape'] for r in E.RULES} == {'threshold', 'sequence', 'new_value'}


@pytest.mark.parametrize('rule', sorted(CASES))
def test_each_rule_fires_on_its_case(hg, E, rule):
    hg.C.update({'WORK_HOURS': '0-0', 'RULES_OFF': ''})                    # every hour is outside working hours
    events = [dict(e) for e in CASES[rule]]
    matches = E.evaluate(hg, {}, events)
    assert rule in {m['rule'] for m in matches}, [m['rule'] for m in matches]
    m = next(m for m in matches if m['rule'] == rule)
    assert m['evidence'] and m['attack']


@pytest.mark.parametrize('rule,events', [
    ('HG-007', [es('login_fail', user=U, ip=X)] * 9),                                 # one short of the threshold
    ('HG-001', [es('mfa_fail', user=U, ip=B)] * 3 + [es('mfa_ok', user=U, ip=B), es('role_change', user=U)]),  # no history
    ('HG-003', [es('login_ok', user=U, ip=A, role='admin'), es('login_ok', user=U, ip=B, role='user')]),
    ('HG-006', [es('update_request', user=U, component='edgeshell', version='1.30.0')]),
    ('HG-019', [src('sshd', 'login_ok', ip=X, user='ops'), src('fail2ban', 'ban', ip=X, jail='sshd')]),  # wrong order
])
def test_rules_stay_quiet_below_their_condition(hg, E, rule, events):
    hg.C['WORK_HOURS'] = '0-0'
    assert rule not in {m['rule'] for m in E.evaluate(hg, {}, [dict(e) for e in events])}


def test_hg003_is_quiet_inside_working_hours(hg, E):
    hg.C.update({'WORK_HOURS': '0-24', 'WORK_DAYS': 'Mon-Sun'})
    assert 'HG-003' not in {m['rule'] for m in E.evaluate(hg, {}, [dict(e) for e in CASES['HG-003']])}


def test_a_sequence_expires_after_its_window(hg, E):
    old = [dict(e, at=time.time() - 7200) for e in [es('token_new_ip', user=U, token='t1')]]
    later = [es('node_command', user=U, node=f'n{i}') for i in range(3)]
    assert 'HG-002' not in {m['rule'] for m in E.evaluate(hg, {}, old + later)}


def test_a_rule_fires_once_per_key_and_window_and_rules_off_silences_it(hg, E):
    mem = {}
    events = [dict(e) for e in CASES['HG-007']] * 2
    assert [m['rule'] for m in E.evaluate(hg, mem, events) if m['rule'] == 'HG-007'] == ['HG-007']
    hg.C['RULES_OFF'] = 'HG-007'
    assert not E.evaluate(hg, {}, [dict(e) for e in CASES['HG-007']])


def test_published_releases_decide_hg006(hg, E):
    mem = {'releases': {'edgeshell': ['1.29.0', '1.30.0']}}
    e = es('update_request', user=U, component='edgeshell', version='1.31.7')
    assert 'HG-006' in {m['rule'] for m in E.evaluate(hg, mem, [e])}
    e = es('update_request', user=U, component='edgeshell', version='1.30.0')
    assert 'HG-006' not in {m['rule'] for m in E.evaluate(hg, {'releases': {'edgeshell': ['1.30.0']}}, [e])}


def test_rules_read_the_ledger_mail_matches_and_write_them_back(hg, E, tmp_path):
    hg.C.update({'RULES': '1'})
    E.append(hg, [{'src': 'hostguard', 'kind': 'mail', 'subject': 'start'}])
    E.rules_step(hg, {})                                                     # the first run starts at the end
    d = spool(hg, tmp_path)
    for i, e in enumerate([ev('mfa_ok', user=U, ip=A)] + [ev('mfa_fail', user=U, ip=B)] * 3
                          + [ev('mfa_ok', user=U, ip=B), ev('role_change', user=U, target=V, role='admin', ip=B)]):
        put(d, N(i), e)
    E.run(hg)
    text = mailed(hg)
    assert 'HG-001' in text and '[P1 Critical] Correlation' in text and 'T1621' in text
    rows = ledger(hg, E)
    match = [r for r in rows if r['src'] == 'rules']
    assert [(r['rule'], r['level']) for r in match] == [('HG-001', 'Critical')] and E.verify(hg, E.utc_day())[0]
    assert rows[-1]['src'] == 'hostguard' and 'HG-001' in rows[-1]['subject']      # its mail follows it
    assert E.export_part(hg)['matches'][-1]['rule'] == 'HG-001'
    E.run(hg)                                                                # its own match is not read as an event
    assert mailed(hg).count('HG-001: MFA') == 1


# ---------------------------------------------------------------- outbound blocking and port scans
def test_the_nftables_table_observes_by_default_and_refuses_only_in_enforce(E):
    obs = E.ruleset('observe', {'192.0.2.0/24'}, set(), [22, 80], [('udp', 123)])
    enf = E.ruleset('enforce', {'192.0.2.0/24'}, set(), [22, 80], [('udp', 123)])
    assert 'reject' not in obs and 'reject with tcp reset' in enf and 'admin-prohibited' in enf
    for text in (obs, enf):
        assert 'hook output' in text and 'hook forward' in text and 'iifname "docker0" jump containers' in text
        assert 'add @would4 { ip daddr . th dport }' in text and 'add @probe4 { ip saddr . tcp dport }' in text
        assert 'elements = { 192.0.2.0/24 }' in text and 'elements = { 22, 80 }' in text and 'udp dport 123 accept' in text
        assert 'ct state established,related accept' in text
    assert 'set allow6 { type ipv6_addr; flags interval; }' in obs          # an empty set has no elements line


def test_the_allowlist_takes_settings_and_refuses_odd_words(hg, E):
    hg.C.update({'EGRESS_ALLOW': 'mqtt.example.com, 192.0.2.7 2001:db8::/32 bad_host; rm', 'EGRESS_ANY': 'udp/123 tcp/99999 x'})
    nets, names = E.allow_entries(hg)
    assert '192.0.2.7/32' in nets and '2001:db8::/32' in nets and 'mqtt.example.com' in names
    assert not any(';' in n or '_' in n for n in names)
    assert E.any_ports(hg) == [('udp', 123)]


NFT_SET = {'would4': [('192.0.2.50', 3333), ('192.0.2.51', 4444)], 'wouldc4': [('192.0.2.60', 3333)],
           'probe4': [('203.0.113.66', p) for p in range(20, 32)]}


def fake_nft(hg, E, monkeypatch, calls):
    monkeypatch.setattr(E, '_which', lambda n: '/usr/sbin/' + n)
    monkeypatch.setattr(E, 'resolve', lambda names, cache, t, ttl=3600: cache)

    real = hg.sh

    def sh(cmd, timeout=120, input=None):
        if 'catch.py' in cmd:                                            # the mail catcher
            return real(cmd, timeout, input)
        calls.append((cmd, input))
        if cmd.startswith('ss '):
            return 0, 'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*'
        if cmd.startswith('nft -j list set'):
            name = cmd.split()[6]
            elems = [{'elem': {'val': {'concat': [a, p]}, 'timeout': 600, 'expires': 500}} for a, p in NFT_SET.get(name, [])]
            return 0, json.dumps({'nftables': [{'metainfo': {}}, {'set': {'name': name, 'elem': elems}}]})
        return 0, ''
    monkeypatch.setattr(hg, 'sh', sh)


def test_observe_records_what_would_be_blocked_and_counts_a_port_scan(hg, E, monkeypatch):
    calls = []
    fake_nft(hg, E, monkeypatch, calls)
    hg.C.update({'EGRESS': 'observe', 'RULES': '1'})
    E.run(hg)                                                               # loads the table
    loaded = [i for c, i in calls if c == 'nft -f -']
    assert loaded and 'reject' not in loaded[0] and 'delete table inet host_guard' in loaded[0]
    E.run(hg)                                                               # reads the sets
    rows = ledger(hg, E)
    wb = [r for r in rows if r['src'] == 'egress']
    assert {(r['dst'], r['port'], r['from']) for r in wb} == {('192.0.2.50', 3333, 'host'), ('192.0.2.51', 4444, 'host'),
                                                             ('192.0.2.60', 3333, 'container')}
    assert all(r['kind'] == 'would_block' for r in wb)
    probe = [r for r in rows if r['kind'] == 'port_probe']
    assert probe == [dict(probe[0], ip='203.0.113.66', ports=12)]
    E.run(hg)                                                               # the matches are mailed at the next run
    assert 'Port scan' in mailed(hg)
    calls.clear()
    E.run(hg)                                                               # nothing new: nothing written twice
    assert [r for r in ledger(hg, E) if r['src'] == 'egress'] == wb
    assert not [c for c, _ in calls if c == 'nft -f -']                    # unchanged table: not reloaded


def test_enforce_needs_seven_days_of_observing_or_now_and_mails_the_admins(hg, E, monkeypatch, tmp_path):
    calls = []
    fake_nft(hg, E, monkeypatch, calls)
    monkeypatch.setattr(hg, 'CONF', str(tmp_path / 'guard.conf'))
    assert E.egress_cmd(hg, ['observe']) == 0 and hg.C['EGRESS'] == 'observe'
    assert E.egress_cmd(hg, ['enforce']) == 2 and hg.C['EGRESS'] == 'observe'
    env = hg.load('envelope.json')
    env['egress']['observe_since'] = time.time() - 8 * 86400
    hg.save(env, 'envelope.json')
    assert E.egress_cmd(hg, ['enforce']) == 0 and hg.C['EGRESS'] == 'enforce'
    assert 'reject with tcp reset' in [i for c, i in calls if c == 'nft -f -'][-1]
    assert 'Outbound blocking switched to enforce' in mailed(hg)
    assert E.egress_cmd(hg, ['observe']) == 0
    assert 'reject' not in [i for c, i in calls if c == 'nft -f -'][-1]
    assert E.egress_cmd(hg, ['off']) == 0
    assert any(c.startswith('nft delete table inet host_guard') for c, _ in calls)
    assert 'EGRESS=off' in (tmp_path / 'guard.conf').read_text()


def test_egress_apply_at_boot_does_nothing_while_off(hg, E, monkeypatch):
    calls = []
    fake_nft(hg, E, monkeypatch, calls)
    assert E.egress_cmd(hg, ['apply']) == 0 and calls == []
    assert not os.path.exists(os.path.join(hg.C['STATE_DIR'], 'envelope.json'))


def test_set_listings_of_any_shape_are_read_and_junk_is_ignored(E):
    plain = {'nftables': [{'set': {'elem': [{'concat': ['192.0.2.1', 80]}, {'concat': ['bad', 80]}, {'concat': ['192.0.2.2', -1]}]}}]}
    assert E.parse_set_json(json.dumps(plain)) == [('192.0.2.1', 80)]
    assert E.parse_set_json('not json') == [] and E.parse_set_json('[]') == []


# ---------------------------------------------------------------- behaviour checks (EDR-lite)
def test_the_audit_rules_cover_the_five_behaviours(E):
    text = E.audit_rules('x86_64')
    for needle in ('-w /tmp -p x -k hg_exec_tmp', '-w /var/tmp -p x', '-w /dev/shm -p x', '-k hg_svc_shell',
                   '-S ptrace -F a0=0x10', '-S listen -F success=1', 'arch=b64', 'arch=b32', 'euid<1000'):
        assert needle in text


def test_audit_records_become_events(E):
    lines = [
        'type=SYSCALL msg=audit(1766830000.1:10): arch=c000003e syscall=59 success=yes exit=0 a0=55 a1=66 ppid=1 pid=4242 '
        'auid=4294967295 uid=0 gid=0 euid=0 comm="x" exe="/tmp/.x/miner" key="hg_exec_tmp"',
        'type=EXECVE msg=audit(1766830000.1:10): argc=1 a0="/tmp/.x/miner"',
        'type=SYSCALL msg=audit(1766830001.1:11): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 ppid=9 pid=50 '
        'auid=4294967295 uid=33 gid=33 euid=33 comm="sh" exe="/usr/bin/dash" key="hg_svc_shell"',
        'type=SYSCALL msg=audit(1766830002.1:12): arch=c000003e syscall=101 success=yes exit=0 a0=10 a1=3e8 ppid=1 pid=77 '
        'auid=1000 uid=1000 gid=1000 euid=1000 comm=6D7920746F6F6C exe="/usr/bin/gdb" key="hg_ptrace"',
        'type=SYSCALL msg=audit(1766830003.1:13): arch=c000003e syscall=50 success=yes a0=3 ppid=1 pid=88 uid=0 euid=0 '
        'comm="nc" exe="/usr/bin/nc.openbsd" key="hg_listen"',
        'type=SYSCALL msg=audit(1766830004.1:14): syscall=59 key="other"',
    ]
    out = E.parse_audit(lines, 1.0)
    assert [(e['kind'], e['exe'], e['uid']) for e in out] == [('exec_tmp', '/tmp/.x/miner', '0'),
                                                            ('service_shell', '/usr/bin/dash', '33'),
                                                            ('ptrace', '/usr/bin/gdb', '1000'),
                                                            ('listen', '/usr/bin/nc.openbsd', '0')]
    assert out[2]['comm'] == 'my tool' and out[2]['target_pid'] == '1000'


def fake_proc(tmp_path, procs):
    root = tmp_path / 'proc'
    (root / '1' / 'ns').mkdir(parents=True)
    os.symlink('mnt:[1]', str(root / '1' / 'ns' / 'mnt'))
    (root / '1' / 'comm').write_text('systemd\n')
    (root / '1' / 'status').write_text('Uid:\t0\t0\t0\t0\nTracerPid:\t0\nPPid:\t0\n')
    for pid, p in procs.items():
        d = root / str(pid)
        (d / 'ns').mkdir(parents=True)
        (d / 'comm').write_text(p['comm'] + '\n')
        (d / 'status').write_text(f'PPid:\t1\nTracerPid:\t{p.get("tracer", 0)}\nUid:\t{p["uid"]}\t{p["uid"]}\t{p["uid"]}\t{p["uid"]}\n')
        if p.get('ns', 'mnt:[1]'):
            os.symlink(p.get('ns', 'mnt:[1]'), str(d / 'ns' / 'mnt'))
        if p.get('exe'):
            os.symlink(p['exe'], str(d / 'exe'))
    return str(root)


def test_the_renamed_miner_and_other_behaviours_are_caught_from_proc(hg, E, tmp_path, monkeypatch):
    prog = tmp_path / 'kworker-helper'
    prog.write_bytes(b'\x7fELF fake')
    hg.PROC = fake_proc(tmp_path, {
        100: {'comm': 'kworker-helper', 'uid': 0, 'exe': str(prog)},             # the renamed miner (HOST-4)
        101: {'comm': 'kworker/0:1', 'uid': 0},                                   # a real kernel thread: no program file
        102: {'comm': 'sh', 'uid': 33, 'exe': '/usr/bin/dash'},                    # www-data runs a shell on the host
        103: {'comm': 'sh', 'uid': 999, 'exe': '/usr/bin/dash', 'ns': 'mnt:[9]'},  # inside a container: not this check
        104: {'comm': 'python3', 'uid': 1000, 'exe': '/usr/bin/python3', 'tracer': 105},
        105: {'comm': 'gdb', 'uid': 1000, 'exe': '/usr/bin/gdb'},
    })
    killed = []
    real = hg.sh

    def sh(cmd, timeout=120, input=None):
        if cmd.startswith('kill -9'):
            killed.append(cmd)
            return 0, ''
        if cmd.startswith('ss '):
            return 0, 'tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:*'
        return real(cmd, timeout, input)
    monkeypatch.setattr(hg, 'sh', sh)
    hg.C['EDR'] = '1'
    s, critical, alerts = {}, [], []
    E.edr_watch(hg, s, critical, alerts)
    assert killed == ['kill -9 100'] and 'named like a kernel thread' in critical[0] and len(critical) == 1
    assert any(f.startswith('100-kworker-helper') for f in os.listdir(hg.path('quarantine')))
    kinds = [(r['kind'], r.get('pid')) for r in ledger(hg, E)]
    assert ('kthread_imitation', '100') in kinds and ('service_shell', '102') in kinds and ('ptrace', '104') in kinds
    assert ('service_shell', '103') not in kinds
    monkeypatch.setattr(hg, 'sh', lambda cmd, timeout=120, input=None: (0, 'tcp LISTEN 0 1 0.0.0.0:22 *\ntcp LISTEN 0 1 0.0.0.0:4444 *')
                        if cmd.startswith('ss ') else (0, ''))
    E.edr_watch(hg, s, [], [])
    assert ('listen_new', None) in [(r['kind'], r.get('pid')) for r in ledger(hg, E)]
    assert [r['kind'] for r in ledger(hg, E)].count('service_shell') == 1           # once per process


def test_watch_runs_the_behaviour_checks_only_with_edr_on(hg, E, tmp_path, monkeypatch):
    prog = tmp_path / 'kswapd0'
    prog.write_bytes(b'x')
    hg.PROC = fake_proc(tmp_path, {200: {'comm': 'kswapd0', 'uid': 0, 'exe': str(prog)}})
    killed = []
    real = hg.sh
    monkeypatch.setattr(hg, 'sh', lambda cmd, timeout=120, input=None: real(cmd, timeout, input) if 'catch.py' in cmd
                        else (killed.append(cmd), (0, ''))[1])
    monkeypatch.setattr(hg, 'PASSWD', str(tmp_path / 'passwd'))
    (tmp_path / 'passwd').write_text('root:x:0:0::/root:/bin/bash\n')
    monkeypatch.setattr(hg, 'snapshot', lambda: {})
    hg.watch()
    assert 'kill -9 200' not in killed
    hg.C['EDR'] = '1'
    hg.watch()
    assert 'kill -9 200' in killed and 'named like a kernel thread' in mailed(hg)


def test_edr_on_writes_the_audit_rules_only_where_auditd_is(hg, E, tmp_path, monkeypatch):
    monkeypatch.setattr(hg, 'CONF', str(tmp_path / 'guard.conf'))
    monkeypatch.setattr(E, 'AUDIT_RULES_FILE', str(tmp_path / 'host-guard.rules'))
    monkeypatch.setattr(E, 'auditd_present', lambda: False)
    assert E.edr_cmd(hg, ['on']) == 0 and not (tmp_path / 'host-guard.rules').exists() and hg.C['EDR'] == '1'
    loads = []
    monkeypatch.setattr(E, 'auditd_present', lambda: True)
    monkeypatch.setattr(hg, 'sh', lambda cmd, timeout=120, input=None: (loads.append(cmd), (0, ''))[1])
    assert E.edr_cmd(hg, ['on']) == 0 and 'hg_exec_tmp' in (tmp_path / 'host-guard.rules').read_text()
    assert E.edr_cmd(hg, ['off']) == 0 and not (tmp_path / 'host-guard.rules').exists()
    assert loads == ['augenrules --load', 'augenrules --load'] and hg.C['EDR'] == '0'


# ---------------------------------------------------------------- the privilege split
def test_without_the_split_downloads_run_in_this_process(hg, E, monkeypatch):
    monkeypatch.setattr(E, 'fetch_unprivileged', lambda *a, **k: pytest.fail('no child without PRIV_SPLIT'))
    assert E.split_user_ids(hg) is None
    with pytest.raises(ValueError):
        hg.fetch('ftp://example.com/x')


def test_the_child_refuses_to_run_as_root(hg, E):
    if not ROOT:
        pytest.skip('needs root')
    r = subprocess.run([sys.executable, '-I', os.path.join(HERE, 'hostguard.py'), 'fetch-child'], input=b'{}',
                       capture_output=True, env={'PATH': '/usr/bin:/bin', 'HOSTGUARD_CONF': '/nonexistent'})
    assert r.returncode == 2 and b'never runs as root' in r.stderr


@pytest.fixture
def split_user():
    if not ROOT or not shutil.which('useradd'):
        pytest.skip('needs root and useradd')
    name = 'hgsplittest'
    subprocess.run(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', name], capture_output=True)
    yield name
    subprocess.run(['userdel', name], capture_output=True)


def test_with_the_split_a_download_runs_as_the_unprivileged_user(hg, E, split_user, tmp_path):
    import pwd
    seen = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen['path'] = self.path
            body = b'{"vulnerabilities": []}'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        hg.C.update({'PRIV_SPLIT': '1', 'SPLIT_USER': split_user})
        ids = E.split_user_ids(hg)
        assert ids == (pwd.getpwnam(split_user).pw_uid, pwd.getpwnam(split_user).pw_gid)
        os.chmod(HERE, 0o755)
        body = hg.fetch(f'http://127.0.0.1:{srv.server_address[1]}/kev.json')
        assert json.loads(body) == {'vulnerabilities': []} and seen['path'] == '/kev.json'
        secret = tmp_path / 'env'
        secret.write_text('SMTP_PASSWORD=x')
        os.chmod(secret, 0o600)
        probe = subprocess.run([sys.executable, '-I', '-c', f'open({str(secret)!r}).read()'], user=ids[0], group=ids[1],
                               extra_groups=[], capture_output=True)
        assert probe.returncode != 0 and b'Permission denied' in probe.stderr     # the child cannot read root's files
        with pytest.raises(ValueError):
            hg.fetch('http://127.0.0.1:1/closed')                                  # its errors come back as errors
    finally:
        srv.shutdown()


def test_split_on_needs_the_user_and_off_puts_everything_back(hg, E, tmp_path, monkeypatch):
    monkeypatch.setattr(hg, 'CONF', str(tmp_path / 'guard.conf'))
    hg.C['SPLIT_USER'] = 'no-such-user-here'
    assert E.split_cmd(hg, ['on']) == 2 and hg.C['PRIV_SPLIT'] == '0'


def test_root_reads_only_what_the_collector_left_and_checks_it_again(hg, E, tmp_path):
    import pwd
    me = pwd.getpwuid(os.getuid()).pw_name
    hg.C.update({'EVENTS': '1', 'SPLIT_USER': me, 'COLLECT_DIR': str(tmp_path / 'collect')})
    out = tmp_path / 'collect' / 'events'
    out.mkdir(parents=True)
    os.chmod(out, 0o700)
    good, _ = E.parse_event(ev('login_ok', user='c' * 64), time.time())
    forged = {'src': 'edgeshell', 'kind': 'node_command', 'at': time.time(), 'node': '$(reboot)'}
    (out / f'{int(time.time() * 1000)}-{"a" * 16}.jsonl').write_text(json.dumps(good) + '\n' + json.dumps(forged) + '\n')
    (out / 'stats.json.tmp').write_text('{}')
    stats = {'dropped': {}}
    got = E.read_collected(hg, stats)
    assert [g['kind'] for g in got] == ['login_ok'] and stats['dropped'] == {'bad field node': 1}
    assert [n for n in os.listdir(out) if n.endswith('.jsonl')] == []


def test_the_collector_writes_only_into_its_own_folder(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    hg.C['COLLECT_DIR'] = str(tmp_path / 'collect')
    put(d, N(1), ev('mfa_fail', user='c' * 64))
    put(d, N(2), ev('nope'))
    assert E.events_collect(hg) == 0
    files = os.listdir(tmp_path / 'collect' / 'events')
    jl = [f for f in files if f.endswith('.jsonl')]
    assert len(jl) == 1 and os.listdir(d) == []
    rows = [json.loads(x) for x in (tmp_path / 'collect' / 'events' / jl[0]).read_text().splitlines()]
    assert [r['kind'] for r in rows] == ['mfa_fail']
    assert oct(os.stat(tmp_path / 'collect' / 'events' / jl[0]).st_mode & 0o777) == '0o600'


# ---------------------------------------------------------------- the dashboard's session alerts reach root
def test_a_replayed_dashboard_session_is_mailed_to_every_admin(hg, E, tmp_path):
    import pwd
    box = str(tmp_path / 'outbox')
    hg.C.update({'PANEL_OUTBOX': box, 'PANEL_USER': pwd.getpwuid(os.getuid()).pw_name, 'MAIL_TO': 'a@example.com, b@example.com',
                 'LEDGER': '1'})
    os.makedirs(box, mode=0o700)
    t = time.time()
    with open(os.path.join(box, f'{int(t * 1000)}-{"5" * 16}.json'), 'w') as f:
        json.dump({'kind': 'session-replay', 'email': 'a@example.com', 'at': t, 'ip': '203.0.113.44', 'enforced': True}, f)
    with open(os.path.join(box, f'{int(t * 1000) + 1}-{"6" * 16}.json'), 'w') as f:
        json.dump({'kind': 'session-replay', 'email': 'evil@example.org', 'at': t, 'ip': '<b>x</b>'}, f)
    hg.panel_outbox()
    text = mailed(hg)
    assert text.count('used from another browser') >= 1 and '203.0.113.44' in text and 'The session was ended' in text
    assert 'evil@example.org' not in text and '<b>x</b>' not in text
    assert ledger(hg, E)[-1]['kind'] in ('session_replay', 'mail')
    assert 'session_replay' in [r['kind'] for r in ledger(hg, E)]


# ---------------------------------------------------------------- release audit 0.7.0 (docs/audits/0.7.0.md)
def test_audit_070_a_user_name_cannot_forge_an_ssh_login(E):
    forged = ['sshd[1]: Invalid user Accepted publickey for root from 6.6.6.6 from 203.0.113.9 port 4242',
              'sshd[1]: Invalid user a from 10.9.9.9 from 203.0.113.9 port 4242',
              'sshd[1]: Invalid user sshd[2]: Accepted publickey for root from 6.6.6.6 port 1 ssh2: x from 203.0.113.9 port 4']
    assert E.parse_ssh(forged, 1.0) == []
    real = ['Accepted publickey for ops from 203.0.113.4 port 50000 ssh2: ED25519 SHA256:AbCd+/9=',          # journal
            'Dec 27 10:00:00 host sshd[99]: Accepted password for ops from 2001:db8::5 port 2 ssh2',         # syslog
            'Dec 27 10:00:01 host sshd-session[7]: Failed password for invalid user admin from 203.0.113.5 port 6 ssh2',
            'Invalid user oracle from 203.0.113.5 port 7']
    out = E.parse_ssh(real, 1.0)
    assert [(e['kind'], e['ip']) for e in out] == [('login_ok', '203.0.113.4'), ('login_ok', '2001:db8::5'),
                                                   ('login_fail', '203.0.113.5')]
    assert out[2]['count'] == 2 and out[2]['user'] == '*'                      # one event per address and run


def test_audit_070_scoped_ipv6_text_never_passes_as_an_address(hg, E):
    bad = 'fe80::1%a"$(id)'
    assert E._ip(bad) == '' and E._ip('::1%<svg/onload=1>') == ''
    assert E.parse_event({'kind': 'login_ok', 'at': time.time(), 'ip': 'fe80::1%x'}, time.time()) == (None, 'bad address')
    hg.C['EGRESS_ALLOW'] = 'fe80::1%x};flush_ruleset;#/128'
    nets, names = E.allow_entries(hg)
    assert not any('%' in n or ';' in n for n in nets | names)


def test_audit_070_a_huge_number_drops_one_event_not_the_batch(hg, E, tmp_path):
    d = spool(hg, tmp_path)
    put(d, N(1), '{"kind":"login_ok","at":1' + '0' * 400 + '}')
    put(d, N(2), ev('login_ok', user='c' * 64))
    E.run(hg)
    assert [r['kind'] for r in ledger(hg, E)] == ['login_ok'] and os.listdir(d) == []


def test_audit_070_root_never_chowns_through_a_link_in_the_collect_folder(E, tmp_path):
    top = tmp_path / 'collect'
    top.mkdir()
    victim = tmp_path / 'etc-systemd'
    victim.mkdir(mode=0o755)
    os.symlink(str(victim), str(top / 'events'))
    with pytest.raises(OSError):
        E.own_folders(str(top), os.getuid() + 1, os.getgid() + 1)
    assert oct(os.stat(victim).st_mode & 0o777) == '0o755' and os.stat(victim).st_uid == os.getuid()
    os.unlink(str(top / 'events'))
    E.own_folders(str(top), os.getuid(), os.getgid())
    assert os.path.isdir(top / 'events') and not os.path.islink(top / 'events')
    installer = open(os.path.join(HERE, 'install.sh'), encoding='utf-8').read()
    assert 'runuser -u hostguard -- mkdir -p -m 0700 /var/lib/host-guard-collect/events' in installer
    assert '-o hostguard -g hostguard /var/lib/host-guard-collect /var/lib/host-guard-collect/events' not in installer


def test_audit_070_a_fake_kernel_thread_is_copied_and_mailed_once_and_never_locks_the_site_down(hg, E, tmp_path, monkeypatch):
    prog = tmp_path / 'kworker-x'
    prog.write_bytes(b'x')
    hg.PROC = fake_proc(tmp_path, {300: {'comm': 'kworker-x', 'uid': 1000, 'exe': str(prog)}})
    real = hg.sh
    kills = []
    monkeypatch.setattr(hg, 'sh', lambda cmd, timeout=120, input=None: real(cmd, timeout, input) if 'catch.py' in cmd
                        else (kills.append(cmd), (0, ''))[1])
    monkeypatch.setattr(hg, 'lockdown', lambda reason: pytest.fail('no lockdown for a process name'))
    monkeypatch.setattr(hg, 'PASSWD', str(tmp_path / 'passwd'))
    (tmp_path / 'passwd').write_text('root:x:0:0::/root:/bin/bash\n')
    monkeypatch.setattr(hg, 'snapshot', lambda: {})
    hg.C.update({'EDR': '1', 'LOCKDOWN': 'web'})
    hg.watch()
    hg.watch()                                                               # it came back
    assert kills.count('kill -9 300') == 2
    assert len(os.listdir(hg.path('quarantine'))) == 1
    assert mailed(hg).count('named like a kernel thread') == 1 and 'No lockdown' in mailed(hg)


def test_audit_070_verify_names_a_sealed_day_whose_file_was_deleted(hg, E):
    hg.C['LEDGER'] = '1'
    E.append(hg, [{'src': 'hostguard', 'kind': 'mail', 'subject': 'x'}])
    E._save_seals(hg, {E.utc_day(): {'hash': 'a' * 64, 'lines': 1}, '2026-12-20': {'hash': 'b' * 64, 'lines': 3}})
    os.remove(os.path.join(E.ledger_dir(hg), f'{E.utc_day()}.jsonl'))
    hg.C['LEDGER_KEEP_DAYS'] = '100000'
    assert E.utc_day() in E.missing_days(hg) and E.ledger_cmd(hg, ['verify']) == 1


def test_audit_070_mqtt_client_ids_cannot_forge_a_refused_sign_in(E):
    forged = ['1766830000: New client connected from 203.0.113.9:1 as New connection from 6.6.6.6:1 on port (p2, c1, k60).',
              '1766830001: Client x disconnected, not authorised. please disconnected.']
    assert E.parse_mqtt(forged, 1.0) == []
    real = ['1766830000: New connection from 203.0.113.9:40000 on port 1883.',
            '1766830000: Client <unknown> disconnected, not authorised.']
    assert E.parse_mqtt(real, 1.0)[0]['ip'] == '203.0.113.9'


def test_audit_070_rule_memory_is_capped(hg, E):
    mem = {}
    events = [es('login_ok', user=f'{i:032x}', ip=A) for i in range(5200)]
    E.evaluate(hg, mem, events)
    assert len(mem['seen_ip']) <= 5000


def test_audit_070_one_endless_log_line_does_not_blind_the_log(hg, E, tmp_path):
    log = tmp_path / 'auth.log'
    log.write_text('')
    env = {}
    E.tail(hg, env, str(log))
    with open(log, 'a') as f:
        f.write('x' * 5000)
    assert E.tail(hg, env, str(log), limit=1000) == []
    with open(log, 'a') as f:
        f.write('\nnext line\n')
    for _ in range(6):
        got = E.tail(hg, env, str(log), limit=1000)
        if got:
            break
    assert got[-1] == 'next line'


def test_audit_070_egress_off_takes_the_table_away_whatever_the_state_file_says(hg, E, monkeypatch):
    calls = []
    fake_nft(hg, E, monkeypatch, calls)
    E.egress_apply(hg, {})
    assert any(c.startswith('nft delete table inet host_guard') for c, _ in calls)


def test_audit_070_tailscale_keeps_working_in_enforce(E):
    text = E.ruleset('enforce', set(), set(), [], [])
    assert 'meta mark & 0x00ff0000 == 0x00080000 accept' in text and 'oifname "tailscale0" accept' in text
    assert 'fd7a:115c:a1e0::/48' in E.DEFAULT_ALLOW


def test_a_service_users_shell_is_seen_without_the_right_to_read_its_program_file(hg, E, tmp_path, monkeypatch):
    """Without CAP_SYS_PTRACE (a container's root) /proc/PID/exe and ns/mnt of another user cannot be read."""
    hg.PROC = fake_proc(tmp_path, {400: {'comm': 'sh', 'uid': 33, 'ns': ''}, 401: {'comm': 'sh', 'uid': 999, 'ns': ''}})
    open(os.path.join(hg.PROC, '400', 'cgroup'), 'w').write('0::/\n')
    open(os.path.join(hg.PROC, '401', 'cgroup'), 'w').write('0::/system.slice/docker-abc.scope\n')
    monkeypatch.setattr(hg, 'sh', lambda cmd, timeout=120, input=None: (1, ''))
    hg.C['EDR'] = '1'
    E.edr_watch(hg, {}, [], [])
    assert [(r['kind'], r['pid'], r['exe']) for r in ledger(hg, E)] == [('service_shell', '400', 'sh')]


def test_a_destination_seen_in_observe_is_recorded_again_when_enforce_refuses_it(hg, E, monkeypatch):
    calls = []
    fake_nft(hg, E, monkeypatch, calls)
    hg.C['EGRESS'] = 'observe'
    E.run(hg)
    E.run(hg)
    hg.C['EGRESS'] = 'enforce'
    E.run(hg)
    E.run(hg)
    kinds = [(r['kind'], r['dst']) for r in ledger(hg, E) if r['src'] == 'egress']
    assert ('would_block', '192.0.2.50') in kinds and ('blocked', '192.0.2.50') in kinds
