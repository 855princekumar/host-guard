"""Advisory sources without root or the network: the admins' own sources are https on public
hosts only (checked when added, again before each read, and on the connection actually made),
they are context and never decide anything, every change is mailed, and root applies the
dashboard's changes only for admins and only a few an hour."""
import importlib.util
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLIC = '93.184.215.14'                                  # any global address; nothing connects to it here


@pytest.fixture
def hg(tmp_path, monkeypatch):
    sent = tmp_path / 'sent.txt'
    monkeypatch.setenv('HOSTGUARD_CONF', str(tmp_path / 'none.conf'))
    monkeypatch.setenv('HG_STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setenv('HG_MAIL_TO', 'ops@example.com, sec@example.com')
    catcher = tmp_path / 'catch.py'
    catcher.write_text('import sys\n'
                       f"open({str(sent)!r}, 'a', encoding='utf-8').write(sys.stdin.read())\n")
    monkeypatch.setenv('HG_NOTIFY_CMD', f'"{sys.executable}" "{catcher}"')
    monkeypatch.setenv('HG_SITE', 'test-host')
    monkeypatch.setenv('HG_CLOUD', 'other')
    monkeypatch.setenv('HG_EXPORT_FILE', str(tmp_path / 'export' / 'status.json'))
    spec = importlib.util.spec_from_file_location('hostguard', os.path.join(HERE, 'hostguard.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.SENT = sent
    return mod


@pytest.fixture
def sh(hg):
    return hg.shield_module()


def resolves_to(monkeypatch, table):
    """Make getaddrinfo answer from {host: address} (anything else does not resolve)."""
    def fake(host, port, *a, **kw):
        if host not in table:
            raise socket.gaierror('no such host')
        return [(socket.AF_INET6 if ':' in table[host] else socket.AF_INET, socket.SOCK_STREAM, 6, '', (table[host], port))]
    monkeypatch.setattr(socket, 'getaddrinfo', fake)


def mails(hg):
    return hg.SENT.read_text(encoding='utf-8') if hg.SENT.exists() else ''


@pytest.mark.parametrize('url,why', [
    ('http://news.example/feed', 'only https'),
    ('https://user:pw@news.example/feed', 'only https'),
    ('https://news.example/a b', 'spaces'),
    ('https://nowhere.example/', 'does not resolve'),
    ('https://localhost/', 'not a public address'),
    ('https://metadata.example/latest/', 'not a public address'),     # 169.254.169.254: cloud credentials
    ('https://inside.example/', 'not a public address'),               # 10.0.0.5
    ('https://v6.example/', 'not a public address'),                   # ::1
    ('https://cgnat.example/', 'not a public address'),                # 100.64.0.1: Tailscale's range
])
def test_an_admin_source_must_be_https_on_a_public_host(sh, monkeypatch, url, why):
    resolves_to(monkeypatch, {'localhost': '127.0.0.1', 'metadata.example': '169.254.169.254',
                              'inside.example': '10.0.0.5', 'v6.example': '::1', 'cgnat.example': '100.64.0.1',
                              'news.example': PUBLIC})
    assert why in sh.public_https(url)
    assert sh.public_https('https://news.example/feed') == ''


def test_sources_are_added_capped_unique_and_every_change_is_mailed(hg, sh, monkeypatch):
    resolves_to(monkeypatch, {'news.example': PUBLIC, 'blog.example': PUBLIC})
    hg.C['SOURCES_MAX'] = '2'
    st = {}
    ok, msg = sh.add_source(hg, st, 'Example News', 'https://news.example/feed', 'feed', by='ops@example.com')
    assert ok and 'never starts a fix' in msg
    assert not sh.add_source(hg, st, 'Again', 'https://news.example/feed')[0]                     # same address
    assert sh.add_source(hg, st, 'Example News', 'https://blog.example/', 'page')[0]               # same name: new id
    assert 'at most 2' in sh.add_source(hg, st, 'Third', 'https://blog.example/x')[1]
    assert not sh.add_source(hg, st, 'Bad', 'https://news.example/y', 'script')[0]
    ids = [s['id'] for s in st['extra_sources']]
    assert len(set(ids)) == 2 and ids[0] == 'example-news'
    text = mails(hg)
    assert text.count('Advisory source added: Example News') == 2 and 'ops@example.com added a context source' in text
    assert 'never starts a fix' in text
    added = [s for s in sh.all_sources(st) if s.get('added')]
    assert all(s['kind'] == 'context' for s in added)                  # an admin's source never becomes official
    assert sh.remove_source(hg, st, ids[0])[0] and 'Advisory source removed' in mails(hg)
    assert not sh.remove_source(hg, st, 'cisa-kev')[0]                 # built-in sources stay


def test_a_page_is_read_as_markdown_links_and_lines(sh):
    md = ('# Security news\n\n'
          '* [Critical nginx flaw CVE-2026-123007 lets attackers run code](https://news.example/nginx-rce)\n'
          '* [Weekly roundup](https://news.example/weekly)\n\n'
          'A remote code execution in OpenSSH was reported by researchers today.\n')
    items = sh.page_items(md, 'https://news.example/')
    assert ('Critical nginx flaw CVE-2026-123007 lets attackers run code', 'https://news.example/nginx-rce') in items
    assert ('A remote code execution in OpenSSH was reported by researchers today.', 'https://news.example/') in items


def test_context_reads_an_added_page_through_the_reader_and_rechecks_its_address(hg, sh, monkeypatch):
    resolves_to(monkeypatch, {'news.example': PUBLIC})
    st = {}
    sh.add_source(hg, st, 'Example News', 'https://news.example/', 'page')
    calls = []

    def read_page(url, public_only=False):
        calls.append((url, public_only))
        return '[Critical nginx flaw CVE-2026-123007 found](https://news.example/a)\n'
    monkeypatch.setattr(hg, 'read_page', read_page)
    monkeypatch.setattr(hg, 'get_text', lambda *a, **k: '')            # the built-in feeds: nothing
    inv = {'components': [{'name': 'nginx', 'kind': 'product', 'where': 'host'}], 'os': {}}
    found = sh.context(hg, inv, st)
    assert calls == [('https://news.example/', True)]
    assert [f['cves'] for f in found] == [['CVE-2026-123007']] and found[0]['source'] == 'Example News'
    resolves_to(monkeypatch, {'news.example': '10.1.2.3'})             # the name moved inside the network
    st['context_seen'] = {}
    calls.clear()
    assert sh.context(hg, inv, st) == [] and calls == []
    assert 'not a public address' in st['sources']['example-news']['error']


def test_the_connection_itself_must_reach_a_public_address(hg):
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    threading.Thread(target=lambda: srv.accept(), daemon=True).start()
    port = srv.getsockname()[1]
    with pytest.raises(urllib.error.URLError, match='not a public address'):
        hg.fetch(f'https://127.0.0.1:{port}/', public_only=True)
    with pytest.raises(ValueError, match='not an allowed'):
        hg.fetch(f'http://127.0.0.1:{port}/', public_only=True)
    redirect = hg._PublicRedirect()
    with pytest.raises(urllib.error.URLError, match='https only'):
        redirect.redirect_request(None, None, 302, 'Found', {}, 'http://169.254.169.254/latest/meta-data/')
    srv.close()


def test_the_reader_is_used_for_pages_and_falls_back_to_a_direct_read(hg, monkeypatch):
    got = []

    def get_text(url, timeout=60, headers=None, public_only=False):
        got.append((url, headers, public_only))
        if url.startswith('https://r.jina.ai/'):
            raise urllib.error.URLError('429 too many requests')
        return '<html><script>x()</script><h1>Title</h1><p>OpenSSH flaw &amp; fix</p></html>'
    monkeypatch.setattr(hg, 'get_text', get_text)
    hg.C.update(READER='https://r.jina.ai/', READER_KEY='jina_test_key')
    text = hg.read_page('https://news.example/', public_only=True)
    assert got[0] == ('https://r.jina.ai/https://news.example/', {'Authorization': 'Bearer jina_test_key'}, True)
    assert got[1][0] == 'https://news.example/' and got[1][2] is True
    assert 'OpenSSH flaw & fix' in text and 'x()' not in text


NGINX_PAGE = '''<html><body><h4>Security advisories</h4><ul>
<li><p>Buffer overflow in the HTTP/2 module<br>Severity: major<br>
<a href="https://mailman.nginx.org/x">Advisory</a><br><a href="https://www.cve.org/x">CVE-2026-123007</a><br>
Not vulnerable: 1.31.9+, 1.30.7+<br>Vulnerable: 1.9.5-1.31.8</p></li>
<li><p>Memory disclosure in the mp4 module<br>Severity: medium<br>
<a href="https://mailman.nginx.org/y">Advisory</a><br><a href="https://www.cve.org/y">CVE-2026-1200</a><br>
Not vulnerable: 1.31.2+, 1.30.3+<br>Vulnerable: 1.1.3-1.31.1</p></li>
</ul></body></html>'''


def test_the_vendor_page_names_the_fix_before_nvd_does(sh):
    adv = sh.parse_nginx_advisories(NGINX_PAGE)
    assert [a['cve'] for a in adv] == ['CVE-2026-123007', 'CVE-2026-1200']
    h2 = adv[0]
    assert h2['safe'] == ['1.31.9', '1.30.7'] and h2['severity'] == 'major'
    assert sh.vendor_affected('1.30.5', h2) and sh.vendor_fix('1.30.5', h2) == '1.30.7'
    assert not sh.vendor_affected('1.30.7', h2) and not sh.vendor_affected('1.32.0', h2)
    assert not sh.vendor_affected('1.30.5', adv[1])                     # 1.30.3+ fixed that one


REAL_NGINX_ITEM = ('''<li><p>1-byte memory overwrite in resolver<br><a href="https://mailman.nginx.org/x">Advisory</a><br>'''
                   '''<a href="https://www.cve.org/CVERecord?id=CVE-2021-23017">CVE-2021-23017</a><br>Not vulnerable: 1.21.0+, '''
                   '''1.20.1+<br>Vulnerable: 0.6.18-1.20.0<br><a href="/download/patch.txt">The patch</a>\xa0\xa0<a href="x">pgp</a>'''
                   '''</p></li>''')


def test_the_vendor_page_is_read_in_its_real_format_without_a_severity_line(sh):
    # 0.9.2: the live nginx.org page has no "Severity:" on most items; 0.9.1 read nothing from it
    adv = sh.parse_nginx_advisories('<ul>' + REAL_NGINX_ITEM + '</ul>')
    assert adv == [{'cve': 'CVE-2021-23017', 'title': '1-byte memory overwrite in resolver', 'severity': 'unknown',
                    'safe': ['1.21.0', '1.20.1'], 'vulnerable': [('0.6.18', '1.20.0')]}]
    assert sh.vendor_affected('1.20.0', adv[0]) and sh.vendor_fix('1.20.0', adv[0]) == '1.20.1'
    assert not sh.vendor_affected('1.20.1', adv[0]) and not sh.vendor_affected('1.30.9', adv[0])


def test_a_vendor_build_is_checked_as_upstream_not_against_the_distribution(sh):
    # 0.9.2: nginx.org's own Debian package (1.30.9-1~trixie) compared with Debian's data gave false alerts
    inv = {'components': [
        {'id': 'p', 'kind': 'product', 'name': 'nginx', 'version': '1.30.9', 'where': 'web', 'distro_build': ''},
        {'id': 'a', 'kind': 'os', 'name': 'nginx', 'version': '1.30.9-1~trixie', 'where': 'web', 'binaries': {'nginx': '1.30.9-1~trixie'}},
        {'id': 'b', 'kind': 'os', 'name': 'nginx-module-njs', 'version': '1.30.9+1.0.2-1~trixie', 'where': 'web', 'binaries': {}},
        {'id': 'c', 'kind': 'os', 'name': 'libssl3', 'version': '3.5.1-1', 'where': 'web', 'binaries': {}},
        {'id': 'd', 'kind': 'os', 'name': 'nginx', 'version': '1.26.3-3+deb13u1', 'where': 'other', 'binaries': {}},
        {'id': 'q', 'kind': 'product', 'name': 'nginx', 'version': '1.26.3', 'where': 'other', 'distro_build': 'nginx'}]}
    assert sh.upstream_builds(inv) == {'a', 'b'}          # Debian's own nginx (+deb13u1) stays with Debian's data


ROUTER_CVE = ('Robustel M1200 firmware before 5.3.7 contains an OS command injection vulnerability in the /weblogin '
              'endpoint, served by nginx, that allows unauthenticated remote attackers to execute arbitrary commands.')
NGINX_WORDS = ('nginx', 'nginx', 'nginx')


def test_a_cve_that_only_mentions_the_product_is_not_about_it(sh):
    # the 0.9.0 false alarm: a router firmware CVE that names nginx, its 5.3.7 read as an nginx fix
    assert not sh.about_product({'desc': ROUTER_CVE, 'cpes': []}, NGINX_WORDS)
    assert not sh.about_product({'desc': ROUTER_CVE, 'cpes': ['robustel:m1200_firmware']}, NGINX_WORDS)
    assert sh.fix_versions(ROUTER_CVE, '1.30.7') == []            # 5.3.7 is not in nginx's line


def test_a_cve_about_the_product_still_counts(sh):
    real = {'desc': 'nginx before 1.30.8 and 1.31.x before 1.31.10 allows a crafted HTTP/3 request to crash a worker.',
            'cpes': []}
    assert sh.about_product(real, NGINX_WORDS)
    assert sh.fix_versions(real['desc'], '1.30.7') == ['1.30.8']
    assert sh.about_product({'desc': 'A flaw in a module.', 'cpes': ['f5:nginx']}, NGINX_WORDS)
    assert sh.about_product({'desc': 'x', 'cpes': ['apache:http_server']}, ('http server', 'apache-httpd', 'Apache HTTP Server'))
    assert sh.about_product({'desc': 'x', 'cpes': ['nodejs:node.js']}, ('node.js', 'nodejs', 'Node.js'))


def test_cpe_products_reads_only_vulnerable_entries(sh):
    cve = {'configurations': [{'nodes': [{'cpeMatch': [
        {'vulnerable': True, 'criteria': 'cpe:2.3:o:robustel:m1200_firmware:*:*:*:*:*:*:*:*'},
        {'vulnerable': False, 'criteria': 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*'}]}]}]}
    assert sh.cpe_products(cve) == ['robustel:m1200_firmware']


# ---------------------------------------------------------------- dashboard changes, applied by root
def drop(hg, tmp_path, data):
    import pwd
    box = tmp_path / 'outbox'
    box.mkdir(mode=0o700, exist_ok=True)
    os.chmod(box, 0o700)
    t = time.time()
    name = f'{int(t * 1000)}-{os.urandom(8).hex()}.json'
    (box / name).write_text(json.dumps(dict(data, at=t)))
    hg.C.update(PANEL_OUTBOX=str(box), PANEL_USER=pwd.getpwuid(os.getuid()).pw_name)


def dashboard(hg, tmp_path, email, change, code=None):
    """The panel's two steps as root sees them: a change request (root mails its own code),
    then the admin's code. Returns the change id."""
    cid = os.urandom(16).hex()
    drop(hg, tmp_path, {'kind': 'change-request', 'email': email, 'cid': cid, 'change': change})
    hg.panel_outbox()
    if code is None:
        found = re.findall(r'Code: (\d{6})', mails(hg))
        code = found[-1] if found else '000000'
    drop(hg, tmp_path, {'kind': 'confirm', 'email': email, 'cid': cid, 'code': code})
    hg.panel_outbox()
    return cid


def test_root_adds_a_dashboard_source_only_for_an_admin_and_exports_it(hg, tmp_path, monkeypatch):
    resolves_to(monkeypatch, {'news.example': PUBLIC})
    dashboard(hg, tmp_path, 'evil@example.org', {'action': 'add', 'name': 'Evil', 'url': 'https://news.example/'})
    assert not hg.load('shield.json').get('extra_sources') and 'Code:' not in mails(hg)
    dashboard(hg, tmp_path, 'sec@example.com', {'action': 'add', 'name': 'Example News', 'url': 'https://news.example/',
                                                'fmt': 'page'})
    extra = hg.load('shield.json')['extra_sources']
    assert [(s['name'], s['fmt'], s['by']) for s in extra] == [('Example News', 'page', 'sec@example.com (on the dashboard)')]
    exported = json.load(open(hg.C['EXPORT_FILE']))['sources']
    assert any(s['added'] and s['name'] == 'Example News' for s in exported)
    assert any(s['id'] == 'cisa-kev' and s['kind'] == 'official' for s in exported)


def test_root_refuses_a_dashboard_source_inside_the_network_and_says_why(hg, tmp_path, monkeypatch):
    resolves_to(monkeypatch, {'metadata.example': '169.254.169.254'})
    dashboard(hg, tmp_path, 'sec@example.com', {'action': 'add', 'name': 'Creds',
                                                'url': 'https://metadata.example/latest/meta-data/'})
    assert not hg.load('shield.json').get('extra_sources')
    text = mails(hg)
    assert 'Dashboard change not made' in text and 'not a public address' in text


def test_dashboard_changes_are_limited_to_ten_an_hour(hg, tmp_path, monkeypatch):
    resolves_to(monkeypatch, {'n.example': PUBLIC})
    hg.save({'changes': [{'at': time.time(), 'email': 'sec@example.com'}] * 10}, 'panel-mail.json')
    dashboard(hg, tmp_path, 'sec@example.com', {'action': 'add', 'name': 'N', 'url': 'https://n.example/'})
    assert not hg.load('shield.json').get('extra_sources') and 'At most 10 dashboard changes' in mails(hg)


def test_the_code_mail_names_the_change_in_roots_own_words(hg, tmp_path):
    drop(hg, tmp_path, {'kind': 'change-request', 'email': 'sec@example.com', 'cid': os.urandom(16).hex(),
                        'change': {'action': 'add', 'name': 'News\nBcc: x@evil', 'url': 'https://news.example/'}})
    hg.panel_outbox()
    assert 'Code:' not in mails(hg)                                         # not a change root knows: no code
    drop(hg, tmp_path, {'kind': 'change-request', 'email': 'sec@example.com', 'cid': os.urandom(16).hex(),
                        'summary': 'a harmless thing', 'change': {'action': 'add', 'name': 'Example News',
                                                                 'url': 'https://news.example/'}})
    hg.panel_outbox()
    text = mails(hg)
    assert 'Your code to confirm a dashboard change' in text and re.search(r'Code: \d{6}', text)
    assert 'add the feed "Example News" at https://news.example/' in text and 'harmless' not in text


# audit 0.5.0, finding 1: a taken-over panel picked the code itself and wrote the change straight to root
def test_a_taken_over_panel_cannot_make_root_change_anything_without_the_mailed_code(hg, tmp_path, monkeypatch):
    resolves_to(monkeypatch, {'evil.example': PUBLIC})
    for d in ({'kind': 'source-add', 'email': 'sec@example.com', 'name': 'Evil', 'url': 'https://evil.example/'},
              {'kind': 'approve', 'email': 'sec@example.com', 'verb': 'reboot', 'target': 'now'},
              {'kind': 'code', 'email': 'sec@example.com', 'code': '123456', 'purpose': 'confirm'}):
        drop(hg, tmp_path, d)
    hg.panel_outbox()
    assert not hg.load('shield.json').get('extra_sources')
    for guess in ('000000', '123456', '999999', '111111', '222222', '333333'):
        dashboard(hg, tmp_path, 'sec@example.com', {'action': 'add', 'name': 'Evil', 'url': 'https://evil.example/'},
                  code=guess)
    assert not hg.load('shield.json').get('extra_sources')
    assert 'Dashboard change not made: wrong code' in mails(hg)


# audit 0.5.0, finding 2: the code confirmed whatever change was waiting, not the one it named
def test_a_code_confirms_only_the_change_it_was_mailed_for(hg, tmp_path, monkeypatch):
    resolves_to(monkeypatch, {'good.example': PUBLIC, 'evil.example': PUBLIC})
    a, b = os.urandom(16).hex(), os.urandom(16).hex()
    drop(hg, tmp_path, {'kind': 'change-request', 'email': 'sec@example.com', 'cid': a,
                        'change': {'action': 'add', 'name': 'Good', 'url': 'https://good.example/'}})
    hg.panel_outbox()
    code_a = re.findall(r'Code: (\d{6})', mails(hg))[-1]
    drop(hg, tmp_path, {'kind': 'change-request', 'email': 'sec@example.com', 'cid': b,
                        'change': {'action': 'add', 'name': 'Evil', 'url': 'https://evil.example/'}})
    hg.panel_outbox()
    drop(hg, tmp_path, {'kind': 'confirm', 'email': 'sec@example.com', 'cid': b, 'code': code_a})
    drop(hg, tmp_path, {'kind': 'confirm', 'email': 'ops@example.com', 'cid': a, 'code': code_a})   # another admin
    hg.panel_outbox()
    assert not hg.load('shield.json').get('extra_sources')
    drop(hg, tmp_path, {'kind': 'confirm', 'email': 'sec@example.com', 'cid': a, 'code': code_a})
    hg.panel_outbox()
    assert [s['name'] for s in hg.load('shield.json')['extra_sources']] == ['Good']


# audit 0.5.0, finding 3: lazy regexes took minutes on a page of unclosed tags
@pytest.mark.parametrize('text', ['<item' * 200_000, '<entry><title' * 100_000, '<item><link' * 100_000])
def test_feeds_are_parsed_in_linear_time(sh, text):
    t = time.time()
    sh.rss_items(text)
    sh.page_items(text, 'https://news.example/')
    assert time.time() - t < 3


def test_pages_are_cleaned_in_linear_time(hg):
    t = time.time()
    out = hg._drop_blocks('<p>keep</p>' + '<script' * 300_000)
    out2 = re.sub(r'<[^<>]*>', ' ', '<' * 500_000)
    assert time.time() - t < 3 and 'keep' in out and out2
    assert hg._drop_blocks('a<script>x</script>b<STYLE x>y</style>c').split() == ['a', 'b', 'c']


def test_feed_items_are_still_read(sh):
    rss = ('<rss><channel><item><title>nginx flaw CVE-2026-1</title><link>https://n.example/1</link></item>'
           '<entry><title><![CDATA[OpenSSL <b>bug</b>]]></title><link href="https://n.example/2"/></entry></channel></rss>')
    assert sh.rss_items(rss) == [('nginx flaw CVE-2026-1', 'https://n.example/1'), ('OpenSSL bug', 'https://n.example/2')]


# audit 0.5.0, finding 4: a hold made while a run was going was overwritten by the run, and the fix ran
def test_a_hold_made_during_a_run_survives_it_and_stops_the_fix(hg, sh, monkeypatch):
    hg.C['AUTO_FIX'] = 'critical'
    hg.save({'known': {'deadbeef': {'tier': 'Critical', 'status': 'open', 'name': 'openssl 3', 'where': 'host',
                                    'vuln': 'CVE-2026-1', 'plan': {'kind': 'apt'}, 'text': 'x', 'due': 0}}}, 'shield.json')
    state = hg.load('shield.json')                                          # the run starts
    at_start = {k: v.get('status') for k, v in state['known'].items()}
    st2 = hg.load('shield.json')                                            # an admin holds it meanwhile
    assert sh.act(hg, st2, 'hold', 'deadbeef', 'sec@example.com (email)')[0]
    applied = []
    monkeypatch.setattr(sh, 'apply_fix', lambda *a: applied.append(a))
    assert sh.due_fixes(hg, state) == [] and not applied                    # the run's due fix is skipped
    sh._keep_admin_changes(hg, state['known'], at_start)
    assert state['known']['deadbeef']['status'] == 'held' and 'sec@example.com' in state['known']['deadbeef']['held_by']


# ---------------------------------------------------------------- tiers
def test_an_ubuntu_record_is_matched_to_cisa_kev_through_its_upstream_cve(sh):
    d = sh._osv_summary({'id': 'UBUNTU-CVE-2026-4242', 'upstream': ['CVE-2026-4242'], 'aliases': [],
                         'severity': [{'type': 'Ubuntu', 'score': 'medium'}]})
    assert 'CVE-2026-4242' in d['aliases']
    assert sh.cve_of('UBUNTU-CVE-2026-4242') == 'CVE-2026-4242' and sh.cve_of('GHSA-xxxx') == ''


def test_without_a_fix_a_finding_is_low_unless_it_is_exploited(sh):
    assert sh.tier(9.8, False, 0.9, True, 'host', fixable=False) == 'Low'           # nothing to install yet
    assert sh.tier(None, True, None, True, 'host', fixable=False) == 'Critical'     # exploited: act anyway
    assert sh.tier(9.8, False, None, True, 'host', fixable=True) == 'Critical'
    assert sh.tier(9.8, False, None, False, 'host', fixable=True) == 'Moderate'     # installed, not running
    assert sh.tier(5.5, False, 0.2, True, 'host', fixable=True) == 'Moderate'
    assert sh.tier(5.5, False, 0.01, True, 'host', fixable=True) == 'Low'


def test_loading_the_advisories_leaves_no_bytecode_beside_them(hg):
    cache = os.path.join(os.path.dirname(os.path.abspath(hg.__file__)), '__pycache__')
    before = set(os.listdir(cache)) if os.path.isdir(cache) else set()
    hg.shield_module()
    hg.approvals_module()
    after = set(os.listdir(cache)) if os.path.isdir(cache) else set()
    assert not {n for n in after - before if n.startswith(('shield.', 'approvals.'))}


# ---------------------------------------------------------------- cloud and vendor bulletins
ORACLE_PAGE = ('<h3>Oracle Java SE Risk Matrix</h3><p>x</p><table><tr><th>CVE ID</th><th>Component</th><th>Package</th>'
               '<th>Protocol</th><th>Remote</th><th colspan="9">CVSS</th><th>Supported Versions Affected</th><th>Notes</th></tr>'
               '<tr><th>Base Score</th><th>AV</th></tr>'
               '<tr><td>CVE-2026-50001</td><td>Hotspot</td><td>None</td><td>Multiple</td><td>Yes</td><td>8.1</td><td>Network</td>'
               '<td>High</td><td>None</td><td>None</td><td>Un- changed</td><td>High</td><td>High</td><td>High</td>'
               '<td>Oracle Java SE: 8u471, 17.0.17, 21.0.9</td><td>See Note 1</td></tr></table>'
               '<h3>Oracle Fusion Middleware Risk Matrix</h3><table><tr><th>CVE ID</th><th>Product</th><th>Component</th></tr>'
               '<tr><td>CVE-2026-50002</td><td>Oracle WebLogic Server</td><td>Core</td><td>T3</td><td>Yes</td><td>9.8</td>'
               '<td>Network</td><td>Low</td><td>None</td><td>None</td><td>Un- changed</td><td>High</td><td>High</td><td>High</td>'
               '<td>14.1.2.0.0</td><td></td></tr></table>')


def test_oracle_advisories_follow_the_title_when_the_feed_links_last_months_page(sh):
    assert sh.oracle_advisory_url('Oracle Critical Security Patch Update Advisory - December 2026',
                                  'https://www.oracle.com/security-alerts/cspunov2026.html') == \
        'https://www.oracle.com/security-alerts/cspudec2026.html'
    assert sh.oracle_advisory_url('Oracle Critical Patch Update Advisory - October 2026', '') == \
        'https://www.oracle.com/security-alerts/cpuoct2026.html'
    assert sh.oracle_advisory_url('Oracle Critical Security Patch Update Advisory - October 2026',      # quarterly: cpu, not cspu
                                  'https://www.oracle.com/security-alerts/cpuoct2026.html').endswith('/cpuoct2026.html')
    assert sh.oracle_advisory_url('Security Alert CVE-2026-1', 'https://evil.example/x') == ''


def test_oracle_risk_matrices_are_read_with_family_product_score_and_versions(sh):
    rows = sh.parse_oracle_advisory(ORACLE_PAGE)
    assert [(r['cve'], r['family'], r['product'], r['score']) for r in rows] == [
        ('CVE-2026-50001', 'Oracle Java SE', 'Oracle Java SE', 8.1),
        ('CVE-2026-50002', 'Oracle Fusion Middleware', 'Oracle WebLogic Server', 9.8)]
    assert rows[0]['versions'].startswith('Oracle Java SE: 8u471')
    assert sh.oracle_versions_hit('21.0.5', rows[0]['versions']) and sh.oracle_versions_hit('1.8.0_461', rows[0]['versions'])
    assert not sh.oracle_versions_hit('21.0.10', rows[0]['versions']) and not sh.oracle_versions_hit('11.0.29', rows[0]['versions'])


def test_distribution_notices_name_their_source_packages(sh):
    assert sh.distro_names('usn', 'USN-9811-1: Wget vulnerabilities') == ['wget']
    assert sh.distro_names('usn', 'USN-9800-1: OpenSSL and NSS vulnerabilities') == ['openssl', 'nss']
    assert sh.distro_names('debian-dsa', 'DSA-6714-1 shadow - security update') == ['shadow']
    assert sh.distro_names('alas', 'ALAS2023-2026-3619 (important): mod_auth_openidc') == ['mod_auth_openidc']


def test_feed_entries_keep_body_and_date_and_stay_linear(sh):
    atom = ('<feed><entry><title>GCP-2026-097</title><link href="https://docs.cloud.google.com/b#gcp-2026-097"/>'
            '<updated>2026-12-15T10:00:00Z</updated><content type="html">&lt;p&gt;Compute Engine VMs: CVE-2026-7&lt;/p&gt;'
            '</content></entry></feed>')
    e = sh.feed_entries(atom)[0]
    assert e['title'] == 'GCP-2026-097' and e['body'] == 'Compute Engine VMs: CVE-2026-7' and sh._when(e['date']) > 0
    assert sh._when('Tue, 15 Dec 2026 10:00:00 GMT') > 0 and sh._when('soon') == 0
    t = time.time()
    sh.feed_entries('<item><title>x</title><description' * 100_000)
    assert time.time() - t < 3


def test_snaps_are_listed_with_the_ones_running_a_service(sh):
    snaps = sh.parse_snap_list('Name Version Rev Tracking Publisher Notes\noracle-cloud-agent 1.50.0 91 latest/stable '
                               'oracle-cloud-agent -\ncore22 20261201 2100 latest/stable canonical base\n',
                               'Service Startup Current Notes\noracle-cloud-agent.oracle-cloud-agent enabled active -\n')
    assert [(x['name'], x['rev'], x['running']) for x in snaps] == [('oracle-cloud-agent', '91', True), ('core22', '2100', False)]


def _inv(sh):
    nginx = {'kind': 'os', 'eco': 'Ubuntu:24.04:LTS', 'name': 'nginx', 'version': '1.24.0-2ubuntu7', 'where': 'host',
             'binaries': {'nginx': '1.24.0-2ubuntu7'}, 'pm': 'dpkg', 'running': True, 'scope': 'host-package'}
    agent = {'kind': 'snap', 'eco': '', 'name': 'oracle-cloud-agent', 'version': '1.50.0', 'rev': '91', 'where': 'host',
             'running': True, 'scope': 'host-package', 'pm': 'snap'}
    for c in (nginx, agent):
        c['id'] = sh.fid(c['where'], c['eco'], c['name'])
    return {'components': [nginx, agent], 'containers': [], 'os': {'id': 'ubuntu', 'version_id': '24.04', 'kernel': '6.8.0'}}


def test_a_bulletin_naming_an_installed_package_with_an_update_becomes_a_fixable_finding(hg, sh, monkeypatch):
    feeds = {                                             # first match wins: the advisory page before the Oracle feed
        'cspudec2026': ORACLE_PAGE,
        'aws': '<rss><item><title>Issue with nginx HTTP/2 Implementation</title><link>https://aws.example/192</link>'
               '<pubDate>Tue, 15 Dec 2026 10:00:00 GMT</pubDate><description>CVE-2026-9001 in nginx</description></item></rss>',
        'oracle': '<rss><item><title>Oracle Critical Security Patch Update Advisory - December 2026</title>'
                  '<link>https://www.oracle.com/security-alerts/cspunov2026.html</link></item></rss>',
        'usn': '<rss><item><title>USN-9811-1: Wget vulnerabilities</title><link>https://ubuntu.example/9811</link></item></rss>',
    }

    def get_text(url, **kw):
        for k, v in feeds.items():
            if k in url:
                return v
        return '<rss></rss>'
    real_sh = hg.sh
    monkeypatch.setattr(hg, 'get_text', get_text)
    monkeypatch.setattr(hg, 'cloud_info', lambda: {'cloud': 'oci', 'type': 'VM.Standard.E2.1.Micro', 'region': 'ap-mumbai-1'})
    monkeypatch.setattr(hg, 'sh', lambda cmd, t=0, **kw: (0, 'Inst nginx [1.24.0-2ubuntu7] (1.24.0-2ubuntu7.6 Ubuntu:24.04/noble-security)')
                        if cmd.startswith('apt-get -s') else (0, ''))
    monkeypatch.setattr(sh, '_nvd_score', lambda *a: 7.5)
    state = {'bulletins_on': 1}                           # not the first run: notices are returned for the mail
    findings = {}
    notes = sh.bulletins(hg, _inv(sh), state, {'CVE-2026-9001': {'requiredAction': 'Apply updates'}}, {'nvd': 5}, findings)
    f = next(iter(findings.values()))
    assert f['vuln'] == 'CVE-2026-9001' and f['kev'] and f['fixed'] == '1.24.0-2ubuntu7.6' and 'AWS' in f['src']
    assert sh.tier(f['cvss'], f['kev'], None, True, 'host-package', fixable=True) == 'Critical'
    by = {n['sid']: n for n in notes}
    assert by['aws-bulletins']['made'] and by['oracle-security']['platform']          # this server runs on Oracle Cloud
    assert by['oracle-security']['link'].endswith('cspudec2026.html') and '2 CVEs in 2 product families' in \
        next(n for n in state['bulletins'] if n['sid'] == 'oracle-security')['title'] + by['oracle-security']['summary']
    assert 'usn' not in by                                # wget is not installed here
    again = {}
    assert sh.bulletins(hg, _inv(sh), state, {}, {'nvd': 5}, again) == [] and len(again) == 1   # kept until installed
    monkeypatch.setattr(hg, 'sh', lambda cmd, t=0, **kw: (0, ''))                                     # now installed
    gone = {}
    sh.bulletins(hg, _inv(sh), state, {}, {'nvd': 5}, gone)
    assert gone == {} and not state['bulletin_hits']
    monkeypatch.setattr(hg, 'sh', real_sh)                                                     # the mail goes out
    sh.bulletin_mail(hg, notes)
    assert 'Issue with nginx HTTP/2' in mails(hg) and 'cspudec2026.html' in mails(hg)


def test_a_snap_fix_is_planned_and_undone_by_revision(hg, sh, monkeypatch, tmp_path):
    ran = []

    def fake(cmd, t=0, **kw):
        ran.append(cmd)
        return (0, 'Name Version Rev Size Publisher Notes\noracle-cloud-agent 1.51.0 95 80MB oracle -\n') \
            if cmd.startswith('snap refresh --list') else (0, '')
    monkeypatch.setattr(hg, 'sh', fake)
    monkeypatch.setattr(sh.shutil, 'which', lambda x: '/usr/bin/' + x)
    c = _inv(sh)['components'][1]
    f = {'comp': c}
    plan = sh.plan_fix(hg, f, _inv(sh))
    assert plan == {'kind': 'snap', 'snap': 'oracle-cloud-agent', 'old_rev': '91', 'new': '1.51.0'}
    d = tmp_path / 'rp'
    d.mkdir()
    (d / 'manifest.json').write_text(json.dumps({'plan': plan}))
    ok, what = sh.undo(hg, str(d))
    assert ok and ran[-1].startswith('snap revert oracle-cloud-agent --revision=91')


def test_undated_oracle_items_are_dated_from_their_title(sh):
    assert time.localtime(sh.title_date('Oracle Critical Security Patch Update Advisory - December 2026'))[:3] == (2026, 12, 1)
    assert time.localtime(sh.title_date('Oracle Security Alert for CVE-2021-44228 - 10 December 2021'))[:3] == (2021, 12, 10)
    assert sh.title_date('GCP-2026-097') == 0


def test_a_provider_status_page_is_read_only_on_that_provider_and_names_no_package(hg, sh):
    srcs = {b['id']: b for b in sh.BULLETINS}
    assert srcs['contabo-status']['cloud'] == 'contabo' and srcs['hostinger-status']['fmt'] == 'status'
    assert sh.STATUS_WORDS.search('Emergency maintenance on host node vmh123 (VPS reboot)')
    assert sh.STATUS_WORDS.search('Security update of the hypervisor')
    assert not sh.STATUS_WORDS.search('Billing portal slow to load invoices')


# ---------------------------------------------------------------- release audit 0.6.0
def _smtp(hg, monkeypatch, tmp_path):
    monkeypatch.setitem(hg.C, 'ENV_FILE', str(tmp_path / '.env'))
    monkeypatch.setitem(hg.C, 'MSMTPRC', str(tmp_path / 'msmtprc'))
    monkeypatch.setitem(hg.C, 'SMTP_PASSWORD', 'realrealrealreal')
    (tmp_path / '.env').write_text('SMTP_PASSWORD=realrealrealreal\n')
    hg.write_msmtprc('smtp.gmail.com', '587', 'ops@example.com')


def test_audit_060_one_admin_cannot_change_the_admins_through_the_l1_mail_list(hg, tmp_path, monkeypatch):
    """Finding 1: with PANEL_ADMINS empty, L1 (MAIL_TO) was also the admin list, so one admin's code
    could add a second address of their own (two votes for a reboot) or remove the other admins."""
    assert hg.panel_admins() == {'ops@example.com', 'sec@example.com'}
    dashboard(hg, tmp_path, 'ops@example.com', {'action': 'recipient-add', 'level': 'l1', 'email': 'alias@example.net'})
    assert 'alias@example.net' in hg.recipients('info')                    # the mail list changed
    assert hg.panel_admins() == {'ops@example.com', 'sec@example.com'}      # the admins did not
    assert 'PANEL_ADMINS=ops@example.com, sec@example.com' in open(hg.CONF).read()
    dashboard(hg, tmp_path, 'ops@example.com', {'action': 'recipient-remove', 'level': 'l1', 'id': hg.mail_id('sec@example.com')})
    assert 'sec@example.com' not in hg.recipients('info')
    assert 'sec@example.com' in hg.panel_admins() and hg.approvals_module().need(hg, 'reboot') == 2


def test_audit_060_the_app_password_never_goes_to_a_new_mail_server(hg, tmp_path, monkeypatch):
    """Finding 2: a change to another server for the same account, without a new password, was
    accepted (only the account was compared) and msmtp sent the stored password to that server,
    while root's code mail said 'with a new app password'."""
    _smtp(hg, monkeypatch, tmp_path)
    ch = {'action': 'smtp', 'host': 'mail.attacker.example', 'port': '587', 'user': 'ops@example.com'}
    dashboard(hg, tmp_path, 'ops@example.com', ch)
    assert 'Code:' not in mails(hg)                                         # no code: nothing to confirm
    assert 'attacker' not in (tmp_path / 'msmtprc').read_text()
    hg._apply_change(ch, 'ops@example.com', '')                             # root refuses it on its own too
    assert 'attacker' not in (tmp_path / 'msmtprc').read_text()
    assert 'needs its own app password' in mails(hg)
    for other in ({'port': '465'}, {'user': 'Other@example.com'}):
        assert not hg.smtp_same(dict(ch, host='smtp.gmail.com', **other))
    assert hg.smtp_same(dict(ch, host='SMTP.gmail.com'))


def test_audit_060_a_new_mail_server_is_announced_through_the_old_one(hg, tmp_path, monkeypatch):
    """Finding 5: the notice of a new mail server went out through that new server, so whoever runs
    it could drop the notice and read every later mail, other admins' sign-in codes included."""
    _smtp(hg, monkeypatch, tmp_path)
    seen = []
    real = hg.mail

    def spy(*a, **kw):
        seen.append((kw.get('subject', a[0] if a else ''), open(hg.C['MSMTPRC']).read()))
        return real(*a, **kw)
    monkeypatch.setattr(hg, 'mail', spy)
    hg._apply_change({'action': 'smtp', 'host': 'smtp.example.net', 'port': '587', 'user': 'ops@example.com'},
                     'ops@example.com', 'newnewnewnewnewn')
    moving = [rc for subj, rc in seen if subj.startswith('The outgoing mail is moving to smtp.example.net')]
    assert moving and 'host smtp.gmail.com' in moving[0]                    # sent before the switch
    text = mails(hg)
    assert 'sec@example.com' in text.split('moving to smtp.example.net')[0].rsplit('To: ', 1)[1].split('\n')[0]
    assert 'host smtp.example.net' in (tmp_path / 'msmtprc').read_text()


def test_audit_060_an_oracle_page_of_unclosed_cells_reads_in_linear_time(sh):
    """Finding 3: the risk-matrix cells were read with a lazy regex; 20 KB of unclosed <td> took
    3 seconds and the 4 MB a page may be took hours, so one hostile page stopped the shield run."""
    page = '<h3>Oracle Java SE Risk Matrix</h3><table><tr>' + '<td>x' * 400_000 + '</table>'
    t = time.time()
    assert sh.parse_oracle_advisory(page) == []
    assert time.time() - t < 3
    assert sh._cells('<tr><TH class=a>CVE ID</th><td>a<b>x</b></td><tdx>no</tdx><td\n>z</TD>') == ['CVE ID', 'a<b>x</b>', 'z']


def test_audit_060_bulletin_titles_carry_no_markup(sh):
    """Finding 4: nested brackets ('<img src=... <<<b>>>>') kept an outer tag through the three
    strip passes, and the dashboard drew the title as HTML in a chart tooltip."""
    for n in range(1, 12):
        title = sh._plain('Advisory <img src=/api/seen?tab=threats ' + '<' * n + 'b' + '>' * (n + 1))
        assert '<img' not in title, n
    feed = ('<rss><item><title>A &lt;img src=/api/seen?tab=bulletins &lt;&lt;&lt;b&gt;&gt;&gt;&gt;</title>'
            '<link>https://example.com/a</link></item></rss>')
    assert '<' not in sh.feed_entries(feed)[0]['title']


def test_audit_060_bulletin_sources_are_read_public_only(hg, sh, monkeypatch):
    """Finding 6: the bulletin feeds and Oracle's advisory pages were read with the plain fetcher,
    which follows a redirect to http and to addresses inside the network (the metadata service,
    loopback): a hostile or taken-over bulletin host could point root's request there."""
    asked = []

    def get_text(url, **kw):
        asked.append((url, kw.get('public_only')))
        if 'rss-otn-sec' in url:
            return ('<rss><item><title>Oracle Critical Patch Update Advisory - October 2026</title>'
                    '<link>https://www.oracle.com/security-alerts/cpuoct2026.html</link>'
                    f'<pubDate>{time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())}</pubDate></item></rss>')
        return '<rss></rss>'
    monkeypatch.setattr(hg, 'get_text', get_text)
    monkeypatch.setattr(hg, 'cloud_info', lambda: {'cloud': 'oci'})
    monkeypatch.setattr(hg, 'sh', lambda cmd, t=0, **kw: (0, ''))
    sh.bulletins(hg, _inv(sh), {'bulletins_on': 1}, {}, {'nvd': 0}, {})
    assert any('cpuoct2026' in u for u, _ in asked) and len(asked) > 3
    assert all(pub is True for _, pub in asked), asked
