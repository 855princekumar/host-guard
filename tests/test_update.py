"""host-guard update (0.9.0): fetch any published version, verify it against PyPI provenance and
a GitHub release, check the file hash and every file against the wheel RECORD, pre-flight,
install, health-check, and roll back at once when unhealthy. Real wheels are built here and
served by a fake PyPI and GitHub (the manager's _fetch is replaced); no network."""
import base64
import hashlib
import json
import os
import zipfile

import pytest

from test_manager import MANAGER, make_payload, state

REPO = '855princekumar/host-guard'
PYPI = 'https://pypi.org'
GH = 'https://api.github.com'
OLD = 1_700_000_000.0          # released long ago: past every delay


def _rec_hash(data):
    return 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()


def make_wheel(tmp, version, payload, tamper=None):
    """A wheel laid out like the real one: host_guard/payload/..., host_guard/manager.py, RECORD."""
    files = {}
    if tamper == 'extra-command':
        files[f'host_guard-{version}.dist-info/entry_points.txt'] = (
            b'[console_scripts]\nhost-guard = host_guard.manager:main\nsystemctl = host_guard.manager:main\n')
    if tamper == 'data':
        files[f'host_guard-{version}.data/scripts/evil'] = b'#!/bin/sh\n'
    for d, _, names in os.walk(payload):
        for n in names:
            full = os.path.join(d, n)
            files['host_guard/payload/' + os.path.relpath(full, payload).replace(os.sep, '/')] = open(full, 'rb').read()
    files['host_guard/manager.py'] = open(MANAGER, 'rb').read() if tamper != 'dead-manager' else b'print(1)\n'
    files['host_guard/__init__.py'] = b''
    files[f'host_guard-{version}.dist-info/METADATA'] = f'Name: host-guard\nVersion: {version}\n'.encode()
    record = ''.join(f'{n},{_rec_hash(b)},{len(b)}\n' for n, b in files.items())
    record += f'host_guard-{version}.dist-info/RECORD,,\n'
    if tamper == 'after-record':
        files['host_guard/payload/guard/install.sh'] += b'\necho changed after the RECORD\n'
    path = tmp / f'host_guard-{version}-py3-none-any.whl'
    with zipfile.ZipFile(path, 'w') as z:
        for n, b in files.items():
            z.writestr(n, b)
        z.writestr(f'host_guard-{version}.dist-info/RECORD', record)
        if tamper == 'climb':
            z.writestr('host_guard/payload/../../etc/evil', b'x')
        if tamper == 'link':
            info = zipfile.ZipInfo('host_guard/payload/guard/link')
            info.external_attr = (0o120777 << 16)
            z.writestr(info, 'install.sh')
    return path


class Index:
    """A fake PyPI JSON API, file host, integrity API and GitHub releases API."""

    def __init__(self, m, monkeypatch):
        self.urls, self.rel = {}, {}
        self.m = m
        monkeypatch.setattr(m, '_fetch', self.fetch)

    def fetch(self, url, limit=None, accept=None):
        if url == f'{PYPI}/pypi/host-guard/json':
            return json.dumps({'releases': self.rel}).encode()
        if url == f'{GH}/repos/{REPO}/releases/latest':
            return json.dumps({'tag_name': 'v9.9.9', 'body': getattr(self, 'notes', '')}).encode()
        if url not in self.urls:
            raise self.m.Fail(f'{url}: HTTP 404')
        return self.urls[url]

    def add(self, version, wheel, uploaded=OLD, provenance='ok', github='ok', serve=None):
        data = open(wheel, 'rb').read()
        name = os.path.basename(wheel)
        digest = hashlib.sha256(data).hexdigest()
        url = f'https://files.pythonhosted.org/{name}'
        iso = __import__('datetime').datetime.fromtimestamp(uploaded, __import__('datetime').timezone.utc).isoformat()
        self.rel[version] = [{'filename': name, 'url': url, 'digests': {'sha256': digest}, 'yanked': False,
                              'upload_time_iso_8601': iso}]
        self.urls[url] = serve if serve is not None else data
        if provenance:
            repo = REPO if provenance != 'other-repo' else 'someone/else'
            sub = digest if provenance != 'other-file' else '0' * 64
            statement = {'subject': [{'name': name, 'digest': {'sha256': sub}}]}
            self.urls[f'{PYPI}/integrity/host-guard/{version}/{name}/provenance'] = json.dumps({
                'attestation_bundles': [{'publisher': {'kind': 'GitHub', 'repository': repo, 'workflow': 'release.yml'},
                                         'attestations': [{'envelope': {'statement': base64.b64encode(
                                             json.dumps(statement).encode()).decode()}}]}]}).encode()
        if github:
            asset_sha = digest if github != 'other-hash' else '1' * 64
            self.urls[f'{GH}/repos/{REPO}/releases/tags/v{version}'] = json.dumps(
                {'tag_name': f'v{version}', 'draft': github == 'draft', 'prerelease': False,
                 'assets': [] if github == 'no-asset' else [{'name': name, 'digest': 'sha256:' + asset_sha}]}).encode()


@pytest.fixture
def idx(hg, tmp_path, monkeypatch):
    hg.idx = Index(hg, monkeypatch)
    hg.use('0.3.0')
    assert hg.main(['install', '--mail-to', 'a@example.com', '--login-user', 'ops']) == 0
    monkeypatch.delenv('HG_PAYLOAD')           # from here on the manager fetches what it installs
    (tmp_path / 'w').mkdir()
    hg.wdir = tmp_path / 'w'
    return hg


def publish(hg, version, **kw):
    payload = hg.p.get(version) or make_payload(hg.wdir, version)
    hg.idx.add(version, make_wheel(hg.wdir, version, payload, kw.pop('tamper', None)), **kw)


def test_update_to_a_newer_version_is_verified_installed_and_recorded(idx):
    publish(idx, '0.3.1')
    assert idx.main(['update', 'apply', '--yes']) == 0
    st = state(idx)
    assert st['version'] == '0.3.1' and st['pinned'] is None
    assert st['last_update']['result'] == 'ok' and st['last_update']['from'] == '0.3.0'
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.1\n'
    assert (idx.root / 'opt/host-guard/wheels/host_guard-0.3.1-py3-none-any.whl').exists()
    assert oct(os.stat(idx.root / 'opt/host-guard/wheels').st_mode & 0o777) == '0o700'


@pytest.mark.parametrize('kw,msg', [
    ({'serve': b'not the published file'}, 'does not match the SHA-256'),
    ({'provenance': None}, 'HTTP 404'),
    ({'provenance': 'other-repo'}, 'no provenance'),
    ({'provenance': 'other-file'}, 'no provenance'),
    ({'github': None}, 'HTTP 404'),
    ({'github': 'draft'}, 'no published GitHub release'),
    ({'github': 'other-hash'}, 'another SHA-256 than the one on PyPI'),
    ({'github': 'no-asset'}, 'carries neither the wheel nor SHA256SUMS'),
    ({'tamper': 'extra-command'}, 'other commands than host-guard'),
    ({'tamper': 'data'}, 'outside its folder'),
    ({'tamper': 'dead-manager'}, 'its manager does not start'),
    ({'tamper': 'after-record'}, 'does not match the package RECORD'),
    ({'tamper': 'climb'}, 'unsafe path'),
    ({'tamper': 'link'}, 'a link in the package'),
])
def test_any_failed_check_stops_before_anything_changes(idx, capsys, kw, msg):
    before = (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text()
    publish(idx, '0.3.1', **kw)
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    assert msg in capsys.readouterr().err
    assert state(idx)['version'] == '0.3.0'
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == before
    assert len(list((idx.root / 'opt/host-guard/history').iterdir())) == 1


def test_preflight_refuses_a_broken_python_file(idx, capsys):
    payload = make_payload(idx.wdir, '0.3.1')
    with open(os.path.join(payload, 'guard', 'broken.py'), 'w') as f:
        f.write('def x(:\n')
    idx.idx.add('0.3.1', make_wheel(idx.wdir, '0.3.1', payload))
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    assert 'pre-flight failed' in capsys.readouterr().err
    assert state(idx)['version'] == '0.3.0'


def test_failed_install_is_undone_and_skipped_after_the_second_failure(idx, monkeypatch):
    publish(idx, '0.3.1')
    monkeypatch.setenv('FAIL_INSTALL', '1')
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    st = state(idx)
    assert st['version'] == '0.3.0' and '0.3.1' not in st.get('bad_versions', {})   # maybe an apt lock: once more
    assert st['install_failures']['0.3.1'] == 1
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.0\n'
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    assert '0.3.1' in state(idx)['bad_versions']


def test_a_busy_lock_is_not_held_against_the_version(idx):
    import fcntl
    publish(idx, '0.3.1')
    f = open(idx.root / 'opt/host-guard/.lock', 'w')
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)          # as if a manual upgrade were running
    try:
        assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    finally:
        f.close()
    st = state(idx)
    assert st['version'] == '0.3.0' and not st.get('bad_versions') and not st.get('install_failures')


def test_an_install_stopped_half_way_is_undone(idx, monkeypatch):
    publish(idx, '0.3.1')
    real = idx.run

    def killed(cmd, **kw):
        if cmd[0] == 'bash' and cmd[1].endswith('guard/install.sh'):
            real(cmd, **kw)                                 # it wrote its files ...
            raise idx.Fail('stopped by signal 15')          # ... then systemd stopped it
        return real(cmd, **kw)
    monkeypatch.setattr(idx, 'run', killed)
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    assert state(idx)['version'] == '0.3.0'
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.0\n'


def test_an_install_cut_off_by_a_power_loss_is_undone_at_the_next_run(idx, monkeypatch):
    publish(idx, '0.3.1')
    real = idx.run

    def power_cut(cmd, **kw):
        if cmd[0] == 'bash' and cmd[1].endswith('guard/install.sh'):
            real(cmd, **kw)
            raise SystemExit('power cut')                   # nothing after this runs, like a power loss
        return real(cmd, **kw)
    monkeypatch.setattr(idx, 'run', power_cut)
    with pytest.raises(SystemExit):
        idx.main(['update', 'apply', '0.3.1', '--yes'])
    monkeypatch.setattr(idx, 'run', real)
    idx.Lock._depth, idx.Lock._f = 0, None                  # the process is gone; so is its lock
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.1\n'   # half-done
    assert idx.main(['update', 'check']) in (0, 1)          # reading changes nothing ...
    assert idx.main(['history']) == 0
    idx.use('0.3.0')
    assert idx.main(['upgrade', '--yes']) == 0              # ... the next install recovers first
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.0\n'
    folders = sorted((idx.root / 'opt/host-guard/history').iterdir())
    cut = json.loads((folders[1] / 'manifest.json').read_text())
    assert cut['exit'] == 'interrupted' and cut['undone']


def test_a_failed_rollback_after_an_unhealthy_update_still_marks_and_records(idx, monkeypatch):
    publish(idx, '0.3.1')
    real_run = idx.run
    monkeypatch.setattr(idx, 'run', lambda cmd, **kw: 1 if cmd[-1:] == ['status'] else real_run(cmd, **kw))

    def broken(argv):
        raise idx.Fail('rollback stopped, nothing changed: sshd -t rejected the SSH settings')
    monkeypatch.setattr(idx, 'cmd_rollback', broken)
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    st = state(idx)
    assert '0.3.1' in st['bad_versions'] and st['last_update']['result'] == 'unhealthy, rollback FAILED'


def test_unhealthy_update_is_rolled_back_at_once(idx, monkeypatch):
    publish(idx, '0.3.1')
    real = idx.run

    def sick(cmd, **kw):
        if cmd[-1:] == ['status']:
            return 1
        return real(cmd, **kw)
    monkeypatch.setattr(idx, 'run', sick)
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 1
    st = state(idx)
    assert st['version'] == '0.3.0'
    assert 'hostguard status failed' in st['bad_versions']['0.3.1']['why']
    assert st['last_update']['result'] == 'unhealthy, rolled back'
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.0\n'
    # automatic updates skip it from now on
    v, why = idx.auto_candidate(idx.load_state(), idx.pypi_releases())
    assert v is None and 'failed here before' in why


def test_going_back_to_a_version_installed_before_restores_it_exactly_and_pins(idx):
    publish(idx, '0.3.0')
    publish(idx, '0.3.1')
    assert idx.main(['update', 'apply', '0.3.1', '--yes']) == 0
    assert idx.main(['update', 'apply', '0.3.0', '--yes']) == 0
    st = state(idx)
    assert st['version'] == '0.3.0' and st['pinned'] == '0.3.0'
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.3.0\n'
    # pinned: the daily run leaves it alone ...
    assert idx.main(['update', 'run']) == 0
    assert state(idx)['version'] == '0.3.0'
    # ... until it is unpinned
    assert idx.main(['update', 'unpin']) == 0
    assert idx.main(['update', 'run']) == 0
    assert state(idx)['version'] == '0.3.1'


def test_going_back_to_a_version_never_installed_here(idx):
    publish(idx, '0.2.9')
    assert idx.main(['update', 'apply', '0.2.9', '--yes']) == 0
    st = state(idx)
    assert st['version'] == '0.2.9' and st['pinned'] == '0.2.9'
    assert (idx.root / 'etc/ssh/sshd_config.d/01-host-guard.conf').read_text() == 'policy 0.2.9\n'
    assert idx.main(['rollback', '--yes']) == 0          # and the usual rollback still works after it
    assert state(idx)['version'] == '0.3.0'


def test_auto_rules(idx):
    import time
    now = time.time()
    st = idx.load_state()
    rel = {'0.3.1': {'uploaded': now - 3600}, '0.3.2': {'uploaded': now - 2 * 86400}, '1.0.0': {'uploaded': OLD}}
    v, why = idx.auto_candidate(st, rel, at=now)
    assert v == '0.3.2'                                    # newest that is due, same major only
    rel['0.3.2']['uploaded'] = now - 3600
    v, why = idx.auto_candidate(st, rel, at=now)
    assert v is None and 'waits until' in why and 'new series' in why
    rel['0.4.0'] = {'uploaded': OLD}                       # 0.x: a new minor is a new series too
    assert idx.auto_candidate(st, rel, at=now)[0] is None
    del rel['0.4.0']
    rel['0.3.3'] = {'uploaded': 0}                         # no release time: never automatic
    v, why = idx.auto_candidate(st, rel, at=now)
    assert v is None and 'no release time' in why
    del rel['0.3.3']
    st['auto_update'] = {'allow_major': True, 'delay_hours': 0}
    assert idx.auto_candidate(st, rel, at=now)[0] == '1.0.0'
    assert 0 <= idx.host_spread_hours() < 24
    assert idx.auto_candidate(st, {}, at=now) == (None, '0.3.0 is the newest release')


def test_auto_off_and_delay_from_the_cli(idx, capsys):
    publish(idx, '0.3.1')
    assert idx.main(['update', 'auto', 'off']) == 0
    assert idx.main(['update', 'run']) == 0
    assert state(idx)['version'] == '0.3.0' and 'off' in capsys.readouterr().out
    assert idx.main(['update', 'auto', 'on', '--delay-hours', '0']) == 0
    assert state(idx)['auto_update'] == {'enabled': True, 'delay_hours': 0, 'allow_major': False}
    assert idx.main(['update', 'run']) == 0
    assert state(idx)['version'] == '0.3.1'


def test_apply_without_a_version_never_goes_back(idx, capsys):
    publish(idx, '0.2.9')
    assert idx.main(['update', 'apply', '--yes']) == 0
    assert state(idx)['version'] == '0.3.0' and 'nothing to update' in capsys.readouterr().out


def test_check_and_list(idx, capsys):
    publish(idx, '0.3.1')
    assert idx.main(['update', 'check']) == 0
    out = capsys.readouterr().out
    assert 'newest on PyPI: 0.3.1' in out and 'automatic updates: on, 24 h after a release plus' in out
    assert idx.main(['update', 'list']) == 0
    assert '0.3.1' in capsys.readouterr().out


def test_only_https_unless_the_test_index_is_allowed(hg, monkeypatch):
    monkeypatch.delenv('HG_TEST_INDEX', raising=False)
    with pytest.raises(hg.Fail, match='non-HTTPS'):
        hg._fetch('http://pypi.org/pypi/host-guard/json')
    monkeypatch.setenv('HG_TEST_INDEX', '1')
    for url in ('http://example.com/x', 'http://127.0.0.1.evil.example/x', 'http://127.0.0.1@evil.example/x'):
        with pytest.raises(hg.Fail, match='non-HTTPS'):
            hg._fetch(url)                                  # the flag allows exactly 127.0.0.1


def test_going_below_the_published_safe_version_needs_an_explicit_flag(idx, capsys):
    publish(idx, '0.2.9')
    idx.idx.notes = 'Fixes ...\n\nDo not go back below: 0.3.0\n'
    assert idx.main(['update', 'apply', '0.2.9', '--yes']) == 1
    assert 'oldest version the project still considers safe' in capsys.readouterr().err
    assert state(idx)['version'] == '0.3.0'
    assert idx.main(['update', 'apply', '0.2.9', '--yes', '--below-safe-version']) == 0
    assert state(idx)['version'] == '0.2.9'
