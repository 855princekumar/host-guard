"""The panel's security promises, tested against a real server on 127.0.0.1: sign-in by
email and a mailed code (single use, expiry, burned after wrong tries, request limits, the
same answer for every address), the outbox the root mailer reads, CSRF, cross-site posts,
SQL injection, escaping, Host check, headers, session expiry, and the read-only status."""
import http.client
import importlib.util
import json
import os
import re
import threading
import time
import urllib.parse

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = 'ops@example.com'


@pytest.fixture
def hp(tmp_path, monkeypatch):
    monkeypatch.setenv('HGP_CONF', str(tmp_path / 'none.conf'))
    spec = importlib.util.spec_from_file_location('hgpanel', os.path.join(HERE, 'hgpanel.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.C.update({'DB': str(tmp_path / 'panel.db'), 'STATUS_FILE': str(tmp_path / 'status.json'),
                  'OUTBOX': str(tmp_path / 'outbox'), 'PORT': '0', 'COOKIE_SECURE': '0'})
    srv = mod.make_server()
    mod.C['PORT'] = str(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield mod
    srv.shutdown()


def outbox(hp):
    """What the panel left for the root mailer, oldest first (and emptied, as the mailer does)."""
    d = hp.C['OUTBOX']
    items = []
    for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        items.append(json.load(open(os.path.join(d, n), encoding='utf-8')))
        os.remove(os.path.join(d, n))
    return items


class Client:
    def __init__(self, mod, host=None):
        self.mod, self.jar = mod, {}
        self.host = host or f'127.0.0.1:{mod.C["PORT"]}'
        self.form_csrf = ''

    def req(self, method, path, form=None, headers=None):
        c = http.client.HTTPConnection('127.0.0.1', int(self.mod.C['PORT']), timeout=10)
        h = {'Host': self.host, 'Cookie': '; '.join(f'{k}={v}' for k, v in self.jar.items())}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        text = r.read().decode('utf-8', 'replace')
        for sc in r.headers.get_all('Set-Cookie') or []:
            k, v = sc.split(';')[0].split('=', 1)
            if 'Max-Age=0' in sc:
                self.jar.pop(k, None)
            else:
                self.jar[k] = v
        r.text = text
        m = re.search(r'name="csrf" value="([^"]+)"', text)
        self.form_csrf = m.group(1) if m else self.form_csrf
        return r

    def ask(self, email=ADMIN):
        self.req('GET', '/login')
        return self.req('POST', '/login', {'csrf': self.form_csrf, 'email': email})

    def code(self, code, email=ADMIN):
        return self.req('POST', '/login/code', {'csrf': self.form_csrf, 'email': email, 'code': code})

    def login(self, email=ADMIN):
        self.ask(email)
        codes = [x['code'] for x in outbox(self.mod) if x['kind'] == 'code' and x['email'] == email]
        return self.code(codes[-1], email)


def test_the_sign_in_page_asks_only_for_an_address(hp):
    r = Client(hp).req('GET', '/')
    assert r.status == 200 and 'name="email"' in r.text and 'type="password"' not in r.text
    assert 'Open problems' not in r.text


def test_an_address_gets_a_code_in_the_outbox_and_the_code_signs_in_once(hp):
    c = Client(hp)
    r = c.ask()
    assert r.status == 200 and 'a code is on its way' in r.text and 'name="code"' in r.text
    items = outbox(hp)
    assert [x['kind'] for x in items] == ['code'] and re.fullmatch(r'\d{6}', items[0]['code'])
    assert c.code(items[0]['code']).status == 303 and 'hg_s' in c.jar
    assert [x['kind'] for x in outbox(hp)] == ['signed-in']                  # every admin is told
    page = c.req('GET', '/').text
    assert 'Sign out' in page and ADMIN in page
    again = Client(hp)
    again.req('GET', '/login')
    assert again.code(items[0]['code']).status == 401                        # single use


def test_the_outbox_files_are_private_and_whole(hp):
    Client(hp).ask()
    d = hp.C['OUTBOX']
    names = os.listdir(d)
    assert len(names) == 1 and re.fullmatch(r'\d{10,16}-[0-9a-f]{16}\.json', names[0])
    if os.name != 'nt':
        assert os.stat(os.path.join(d, names[0])).st_mode & 0o077 == 0


def test_only_a_hash_of_the_code_is_stored(hp):
    Client(hp).ask()
    code = outbox(hp)[0]['code']
    row = hp.db().execute('SELECT salt, code_hash FROM codes').fetchone()
    assert code not in row and row[1] == hp.sha(row[0] + code)


def test_every_address_gets_the_same_answer(hp):
    a, b = Client(hp).ask(ADMIN), Client(hp).ask('nobody@example.org')
    strip = lambda r, e: re.sub(r'value="[^"]+"', '', r.text).replace(e, 'X')      # noqa: E731
    assert a.status == b.status == 200 and strip(a, ADMIN) == strip(b, 'nobody@example.org')


def test_a_code_expires(hp):
    c = Client(hp)
    c.ask()
    code = outbox(hp)[0]['code']
    hp.db().execute('UPDATE codes SET created = created - 601')
    assert c.code(code).status == 401


def test_five_wrong_codes_burn_it(hp):
    c = Client(hp)
    c.ask()
    code = outbox(hp)[0]['code']
    for i in range(5):
        assert c.code(str((int(code) + 1 + i) % 10 ** 6).zfill(6)).status == 401
    assert c.code(code).status == 401                                         # the right one, burned
    assert 'code burned' in [r[0] for r in hp.db().execute('SELECT event FROM audit')]


def test_three_requests_per_browser_and_ten_per_address_in_ten_minutes(hp):
    c = Client(hp)
    for _ in range(5):
        assert c.ask().status == 200                                          # same answer every time
    assert len([x for x in outbox(hp) if x['kind'] == 'code']) == 3
    for _ in range(12):
        assert Client(hp).ask().status == 200
    assert len([x for x in outbox(hp) if x['kind'] == 'code']) == 7         # 10 per address in all


def test_a_code_works_only_in_the_browser_that_asked_for_it(hp):
    admin, other = Client(hp), Client(hp)
    admin.ask()
    code = outbox(hp)[0]['code']
    other.ask()                                                               # does not replace the admin's code
    outbox(hp)
    for i in range(6):                                                        # nor burn it with wrong tries
        other.code(str((int(code) + 1 + i) % 10 ** 6).zfill(6))
    assert other.code(code).status == 401 and 'hg_s' not in other.jar         # the stolen code is useless there
    assert admin.code(code).status == 303 and 'hg_s' in admin.jar


def test_wrong_codes_still_count_while_guessing_is_blocked(hp):
    for i in range(10):                                                       # trip the shared 127.0.0.1 block
        c = Client(hp)
        c.ask(f'guess{i}@example.org')
        c.code('000000', f'guess{i}@example.org')
    outbox(hp)
    c = Client(hp)
    c.ask()
    code = outbox(hp)[0]['code']
    for i in range(5):
        assert 'Too many failed' in c.code(str((int(code) + 1 + i) % 10 ** 6).zfill(6)).text
    r = c.code(code)                                                          # burned, block or not:
    assert r.status == 429 and 'hg_s' not in c.jar                            # still blocked, never signed in


def test_wrong_codes_are_401_until_the_block_then_429_with_retry_after(hp):
    # found by edge-redteam (WEB-AUTH-LOCKOUT, 28 Dec 2026): the block answered 401, like a wrong code
    for i in range(10):
        c = Client(hp)
        c.ask(f'guess{i}@example.org')
        r = c.code('000000', f'guess{i}@example.org')
        assert r.status == 401 and r.getheader('Retry-After') is None
        assert 'That code is not valid' in r.text
    outbox(hp)
    c = Client(hp)
    c.ask()
    r = c.code('000000')
    assert r.status == 429 and 'Too many failed sign-ins' in r.text
    assert r.getheader('Retry-After') == str(int(float(hp.C['LOCK_MIN']) * 60))
    assert 'name="csrf"' in r.text and 'hg_s' not in c.jar                   # the same page, a new form token


def test_a_burned_code_is_401_when_not_blocked(hp):
    c = Client(hp)
    c.ask()
    code = outbox(hp)[0]['code']
    for i in range(5):
        assert c.code(str((int(code) + 1 + i) % 10 ** 6).zfill(6)).status == 401
    r = c.code(code)
    assert r.status == 401 and r.getheader('Retry-After') is None


def test_codes_take_ascii_digits_only(hp):
    c = Client(hp)
    c.ask()
    code = outbox(hp)[0]['code']
    arabic = ''.join(chr(0x660 + int(d)) for d in code)
    assert c.code(arabic).status == 401


def test_after_ten_failures_no_more_guesses_but_the_right_code_still_gets_in(hp):
    # every visitor comes through the tunnel as 127.0.0.1: the block must slow guessing
    # without letting anyone lock the real admin out
    for i in range(10):
        Client(hp).ask(f'guess{i}@example.org')
        outbox(hp)
        c = Client(hp)
        c.req('GET', '/login')
        c.code('000000', f'guess{i}@example.org')
    c = Client(hp)
    c.ask()
    code = outbox(hp)[0]['code']
    r = c.code('111111' if code != '111111' else '222222')
    assert r.status == 429 and 'Too many failed sign-ins' in r.text
    c.req('GET', '/login')
    c.ask()
    code = [x['code'] for x in outbox(hp) if x['kind'] == 'code'][-1]
    assert c.code(code).status == 303


def test_not_an_address_and_sql_injection(hp):
    for e in ("' OR 1=1 --", "admin'--@x", 'a@b', '<script>@x.com'):
        r = Client(hp).ask(e)
        assert r.status == 400 and 'Enter an email address' in r.text
    assert outbox(hp) == []
    c = Client(hp)
    c.ask()
    outbox(hp)
    assert c.code("1' OR '1'='1").status == 401 and 'hg_s' not in c.jar


def test_sign_in_shows_the_status_and_escapes_it(hp):
    json.dump({'site': '<script>alert(1)</script>', 'generated': time.time(), 'health': {'at': time.time(), 'problems': 0},
               'open_problems': [{'key': 'disk', 'subject': 'Disk <b>91%</b>', 'at': time.time()}],
               'mails': [{'at': time.time(), 'subject': 'Daily report', 'level': 'info'}]},
              open(hp.C['STATUS_FILE'], 'w'))
    c = Client(hp)
    assert c.login().status == 303
    page = c.req('GET', '/classic').text
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in page and '<script' not in page
    assert 'Disk &lt;b&gt;91%&lt;/b&gt;' in page and '1 open problem' in page and 'Daily report' in page
    shell = c.req('GET', '/').text                                        # the dashboard frame escapes it too
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in shell and '<script>alert' not in shell


def test_forms_need_their_csrf_token(hp):
    c = Client(hp)
    c.req('GET', '/login')
    assert c.req('POST', '/login', {'csrf': 'forged', 'email': ADMIN}).status == 403
    assert outbox(hp) == []
    c = Client(hp)
    assert c.login().status == 303
    assert c.req('POST', '/logout', {'csrf': 'forged'}).status == 403
    token = re.search(r'name="csrf" value="([^"]+)"', c.req('GET', '/').text).group(1)
    assert c.req('POST', '/logout', {'csrf': token}).status == 303
    assert 'name="email"' in c.req('GET', '/').text                   # signed out


def test_foreign_host_header_is_refused(hp):
    assert Client(hp, host='evil.example:80').req('GET', '/').status == 400


def test_security_headers_and_cookie_flags(hp):
    c = Client(hp)
    r = c.req('GET', '/login')
    csp = r.headers['Content-Security-Policy']
    assert "default-src 'none'" in csp and 'script' not in csp and "frame-ancestors 'none'" in csp
    assert r.headers['X-Frame-Options'] == 'DENY' and r.headers['Cache-Control'] == 'no-store'
    r = c.login()
    sc = ' '.join(r.headers.get_all('Set-Cookie'))
    assert 'HttpOnly' in sc and 'SameSite=Strict' in sc


def test_idle_sessions_expire(hp):
    c = Client(hp)
    c.login()
    hp.db().execute('UPDATE sessions SET seen = seen - 3600')
    assert 'name="email"' in c.req('GET', '/').text


def test_only_the_token_hash_is_stored(hp):
    c = Client(hp)
    c.login()
    stored = [r[0] for r in hp.db().execute('SELECT token_hash FROM sessions')]
    assert c.jar['hg_s'] not in stored and hp.sha(c.jar['hg_s']) in stored


def test_a_session_from_before_email_sign_in_is_not_accepted(hp):
    con = hp.db()
    con.execute("INSERT INTO sessions (token_hash, csrf, created, seen, ip, email) VALUES (?, 'x', ?, ?, '127.0.0.1', '')",
                (hp.sha('old-token'), time.time(), time.time()))
    c = Client(hp)
    c.jar['hg_s'] = 'old-token'
    assert 'name="email"' in c.req('GET', '/').text


def test_large_bodies_are_refused(hp):
    r = Client(hp).req('POST', '/login', headers={'Content-Type': 'application/x-www-form-urlencoded'},
                       form={'x': 'y' * 10000})
    assert r.status == 400


def test_a_remote_bind_needs_allow_remote(hp):
    hp.C.update({'BIND': '0.0.0.0', 'ALLOW_REMOTE': '0'})
    with pytest.raises(SystemExit):
        hp.make_server()


def test_a_form_post_from_another_site_is_refused(hp):
    c = Client(hp)
    assert c.login().status == 303
    token = re.search(r'name="csrf" value="([^"]+)"', c.req('GET', '/').text).group(1)
    assert c.req('POST', '/logout', {'csrf': token}, {'Origin': 'https://evil.example'}).status == 403
    assert c.req('POST', '/logout', {'csrf': token}, {'Sec-Fetch-Site': 'cross-site'}).status == 403
    assert 'Sign out' in c.req('GET', '/').text                                  # still signed in
    con = hp.db()
    assert con.execute("SELECT COUNT(*) FROM audit WHERE event = 'cross-site post'").fetchone()[0] == 2
    assert c.req('POST', '/logout', {'csrf': token}, {'Origin': f'http://127.0.0.1:{hp.C["PORT"]}',
                                                      'Sec-Fetch-Site': 'same-origin'}).status == 303


def test_a_browser_sending_origin_null_is_judged_by_sec_fetch_site(hp):
    """Chrome sends Origin: null on a same-origin form post under Referrer-Policy: no-referrer
    (found by the red team's browser stage: the admin could not sign in)."""
    c = Client(hp)
    assert c.login().status == 303
    token = re.search(r'name="csrf" value="([^"]+)"', c.req('GET', '/').text).group(1)
    assert c.req('POST', '/logout', {'csrf': token}, {'Origin': 'null'}).status == 403            # no proof
    assert c.req('POST', '/logout', {'csrf': token}, {'Origin': 'null', 'Sec-Fetch-Site': 'same-site'}).status == 403
    assert c.req('POST', '/logout', {'csrf': token}, {'Origin': 'null', 'Sec-Fetch-Site': 'same-origin'}).status == 303


def test_a_negative_or_signed_length_is_refused_before_any_body_is_read(hp):
    """Audit 0.3.0: Content-Length: -1 passed the size check and the whole stream was read."""
    import socket
    for length in ('-1', '+5', ' 99999999', '1e9'):
        s = socket.create_connection(('127.0.0.1', int(hp.C['PORT'])), timeout=10)
        s.sendall(f'POST /login HTTP/1.1\r\nHost: 127.0.0.1:{hp.C["PORT"]}\r\n'
                  f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n'.encode())
        assert s.recv(64).split(b' ')[1] in (b'400', b'403'), length
        s.close()


def test_the_audit_listing_prints_no_terminal_control_characters(hp, capsys):
    con = hp.db()
    hp.audit(con, '127.0.0.1', 'cross-site post', 'https://evil.example\x1b]0;owned\x07\x1b[2J')
    con.close()
    hp.main(['audit'])
    out = capsys.readouterr().out
    assert 'evil.example' in out
    assert '\x1b' not in out and '\x07' not in out


# ---------------------------------------------------------------- advisory sources (two steps, a fresh code)
def change(c, **form):
    c.req('GET', '/sources')
    return c.req('POST', '/sources/change', dict({'csrf': c.form_csrf}, **form))


def test_adding_a_source_asks_root_for_a_code_and_passes_the_admins_code_on(hp):
    c = Client(hp)
    assert c.login().status == 303
    outbox(hp)
    r = change(c, action='add', name='Example News', url='https://news.example/feed', fmt='feed')
    assert r.status == 200 and 'Confirm: <b>add the feed' in r.text
    items = outbox(hp)
    assert [(x['kind'], x['email'], x['change']) for x in items] == [
        ('change-request', ADMIN, {'action': 'add', 'name': 'Example News', 'url': 'https://news.example/feed', 'fmt': 'feed'})]
    assert 'code' not in items[0]                                           # the panel never sees the code
    cid = items[0]['cid']
    assert c.req('POST', '/sources/confirm', {'csrf': c.form_csrf, 'code': '12a456'}).status == 401
    r = c.req('POST', '/sources/confirm', {'csrf': c.form_csrf, 'code': '123456'})
    assert r.status == 200 and 'Sent to the server with your code' in r.text
    assert [(x['kind'], x['cid'], x['code'], x['email']) for x in outbox(hp)] == [('confirm', cid, '123456', ADMIN)]
    events = [e for (e,) in hp.db().execute('SELECT event FROM audit')]
    assert 'change code requested' in events and 'change code entered' in events


def test_a_change_waits_only_in_the_session_that_asked_for_it(hp):
    a, b = Client(hp), Client(hp)
    a.login()
    b.login()
    outbox(hp)
    change(a, action='add', name='Mine', url='https://news.example/', fmt='page')
    outbox(hp)
    b.req('GET', '/sources')
    assert b.req('POST', '/sources/confirm', {'csrf': b.form_csrf, 'code': '123456'}).status == 401
    assert outbox(hp) == []
    assert a.req('POST', '/sources/confirm', {'csrf': a.form_csrf, 'code': '123456'}).status == 200


def test_five_tries_per_change_and_five_changes_per_admin_in_ten_minutes(hp):
    c = Client(hp)
    c.login()
    outbox(hp)
    change(c, action='add', name='Mine', url='https://news.example/', fmt='page')
    for i in range(6):
        c.req('POST', '/sources/confirm', {'csrf': c.form_csrf, 'code': str(100000 + i)})
    assert [x['kind'] for x in outbox(hp)].count('confirm') == 5
    for i in range(5):
        change(c, action='remove', id=f'src-{i}')
    assert change(c, action='remove', id='src-9').status == 400
    assert [x['kind'] for x in outbox(hp)].count('change-request') == 4     # 5 in 10 minutes, the first included


def test_source_changes_are_checked_and_need_the_session_token(hp):
    c = Client(hp)
    c.login()
    outbox(hp)
    for bad in ({'action': 'add', 'name': 'x', 'url': 'http://news.example/'},
                {'action': 'add', 'name': 'x', 'url': 'https://news.example/ a'},
                {'action': 'add', 'name': '', 'url': 'https://news.example/'},
                {'action': 'add', 'name': 'x', 'url': 'https://news.example/', 'fmt': 'script'},
                {'action': 'remove', 'id': '../../etc'},
                {'action': 'drop-table'}):
        assert change(c, **bad).status == 400
    assert outbox(hp) == []
    c.req('GET', '/sources')
    r = c.req('POST', '/sources/change', {'csrf': 'forged', 'action': 'add', 'name': 'x', 'url': 'https://n.example/'})
    assert r.status == 403 and outbox(hp) == []
    assert Client(hp).req('GET', '/sources').text.count('name="email"') == 1  # signed out: the sign-in page


def test_the_sources_page_lists_what_root_exported_and_escapes_it(hp):
    json.dump({'site': 'x', 'generated': time.time(), 'sources': [
        {'id': 'cisa-kev', 'name': 'CISA KEV', 'url': 'https://www.cisa.gov/x', 'kind': 'official', 'added': False},
        {'id': 'evil', 'name': '<script>alert(1)</script>', 'url': 'https://e.example/"><b>', 'kind': 'context',
         'added': True, 'by': 'ops@example.com (on the dashboard)', 'failing': True, 'error': 'HTTP 404'}]},
              open(hp.C['STATUS_FILE'], 'w'))
    c = Client(hp)
    c.login()
    page = c.req('GET', '/sources').text
    assert 'CISA KEV' in page and 'built in' in page and 'failing: HTTP 404' in page
    assert '<script>alert' not in page and '&lt;script&gt;' in page and '"><b>' not in page
    assert 'value="evil"' in page and 'Remove' in page


# ---------------------------------------------------------------- advisories and approvals
def approve(c, **form):
    c.req('GET', '/advisories')
    return c.req('POST', '/change', dict({'csrf': c.form_csrf, 'action': 'approve'}, **form))


def test_fix_now_needs_a_fresh_code_and_reaches_root_as_an_approval(hp):
    c = Client(hp)
    c.login()
    outbox(hp)
    r = approve(c, verb='fix', target='deadbeef', what='openssl 3.0.2: CVE-2026-1111')
    assert r.status == 200 and 'Confirm: <b>fix now finding deadbeef (openssl 3.0.2: CVE-2026-1111)' in r.text
    req = outbox(hp)[0]
    assert (req['kind'], req['change']) == ('change-request', {'action': 'approve', 'verb': 'fix', 'target': 'deadbeef'})
    r = c.req('POST', '/confirm', {'csrf': c.form_csrf, 'code': '654321'})
    assert r.status == 200 and 'Open findings' in r.text
    assert [(x['kind'], x['cid'], x['code'], x['email']) for x in outbox(hp)] == [('confirm', req['cid'], '654321', ADMIN)]


def test_approvals_are_checked_before_any_code_is_sent(hp):
    c = Client(hp)
    c.login()
    outbox(hp)
    for bad in ({'verb': 'fix', 'target': '../../x'}, {'verb': 'reboot', 'target': 'deadbeef'},
                {'verb': 'shell', 'target': 'deadbeef'}, {'verb': 'fix', 'target': 'now'}, {'verb': 'hold'}):
        assert approve(c, **bad).status == 400
    assert outbox(hp) == []
    assert approve(c, verb='reboot', target='now').status == 200


def test_the_advisories_page_shows_findings_waiting_approvals_and_the_log_escaped(hp):
    json.dump({'site': 'x', 'generated': time.time(), 'reboot_needed': True,
               'advisories': [{'id': 'deadbeef', 'tier': 'Critical', 'status': 'open', 'name': '<img src=x>', 'where': 'host',
                               'vuln': 'CVE-2026-1111', 'fixable': True}],
               'approvals': {'waiting': [{'action': 'reboot', 'target': 'now', 'summary': 'reboot now', 'need': 2,
                                          'expires': time.time() + 60, 'approvals': [{'by': 'sec@example.com', 'channel': 'email'}]}],
                             'log': [{'at': time.time(), 'action': 'hold', 'target': 'deadbeef', 'by': 'sec@example.com',
                                      'channel': 'email', 'result': 'done: held'}]}},
              open(hp.C['STATUS_FILE'], 'w'))
    c = Client(hp)
    c.login()
    page = c.req('GET', '/advisories').text
    assert '<img src=x>' not in page and '&lt;img src=x&gt;' in page
    assert 'Fix now' in page and 'Hold' in page and 'Approve a reboot now' in page
    assert '1 of 2: sec@example.com (email)' in page and 'done: held' in page


# ---------------------------------------------------------------- the dashboard (one page, Apache ECharts)
def test_the_dashboard_runs_only_its_own_files_with_their_hash_checked(hp):
    c = Client(hp)
    c.login()
    r = c.req('GET', '/')
    csp = r.headers['Content-Security-Policy']
    assert "script-src 'self'" in csp and 'unsafe' not in csp and "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp
    tags = re.findall(r'<script[^>]*>', r.text, re.I)
    assert len(tags) == 2 and all(re.search(r'src="/static/[a-z.]+\.js\?v=[\w-]+" integrity="sha384-', t) for t in tags)
    assert re.search(r'<script[^>]*>[^<]', r.text, re.I) is None           # no inline script at all
    for name in ('app.js', 'app.css', 'echarts.min.js'):
        f = c.req('GET', '/static/' + name)
        assert f.status == 200 and f.headers['X-Content-Type-Options'] == 'nosniff'
    assert c.req('GET', '/login').headers['Content-Security-Policy'].count('script') == 0   # sign-in: no script


def test_only_the_named_static_files_are_served(hp):
    c = Client(hp)
    for path in ('/static/hgpanel.py', '/static/../hgpanel.py', '/static/%2e%2e/hgpanel.py', '/static/README.md',
                 '/static/', '/static/app.js/'):
        assert c.req('GET', path).status == 404, path


def test_the_status_json_needs_a_session(hp):
    json.dump({'site': 'x', 'generated': time.time(), 'gui': {'jails': {'sshd': {'now': 1, 'total': 3, 'ips': ['45.33.32.156']}}}},
              open(hp.C['STATUS_FILE'], 'w'))
    c = Client(hp)
    r = c.req('GET', '/api/status')
    assert r.status == 401 and 'sshd' not in r.text
    c.login()
    r = c.req('GET', '/api/status')
    assert r.status == 200 and r.headers['Content-Type'] == 'application/json'
    assert json.loads(r.text)['gui']['jails']['sshd']['ips'] == ['45.33.32.156']


def test_polling_alone_does_not_keep_an_idle_session_open(hp):
    c = Client(hp)
    c.login()
    con = hp.db()
    con.execute('UPDATE sessions SET seen = seen - 600')
    before = con.execute('SELECT seen FROM sessions').fetchone()[0]
    assert c.req('GET', '/api/status').status == 200
    assert con.execute('SELECT seen FROM sessions').fetchone()[0] == before
    assert c.req('GET', '/api/status', headers={'X-HG-Active': '1'}).status == 200
    assert con.execute('SELECT seen FROM sessions').fetchone()[0] > before + 500
    con.execute('UPDATE sessions SET seen = seen - 3600')
    assert c.req('GET', '/api/status').status == 401


def test_ban_and_unban_need_a_fresh_code_and_refuse_local_addresses(hp):
    json.dump({'site': 'x', 'generated': time.time(), 'gui': {'jails': {'sshd': {'now': 1, 'total': 1, 'ips': ['45.33.32.156']}}}},
              open(hp.C['STATUS_FILE'], 'w'))
    c = Client(hp)
    c.login()
    outbox(hp)
    page = c.req('GET', '/bans').text
    assert '45.33.32.156' in page and 'Unban' in page
    for ip in ('127.0.0.1', '10.0.0.3', '192.168.1.1', '::1', 'fe80::1', '0.0.0.0', 'x', '45.33.32.156; reboot'):
        r = c.req('POST', '/change', {'csrf': c.form_csrf, 'action': 'ban', 'jail': 'sshd', 'ip': ip})
        assert r.status == 400 and 'not a private' in r.text, ip
    r = c.req('POST', '/change', {'csrf': c.form_csrf, 'action': 'ban', 'jail': 'ssh d; id', 'ip': '8.8.8.8'})
    assert r.status == 400
    assert outbox(hp) == []
    r = c.req('POST', '/change', {'csrf': c.form_csrf, 'action': 'unban', 'jail': 'sshd', 'ip': '45.33.32.156'})
    assert r.status == 200 and 'Confirm: <b>unban 45.33.32.156 from the fail2ban jail sshd' in r.text
    req = outbox(hp)[0]
    assert req['change'] == {'action': 'unban', 'jail': 'sshd', 'ip': '45.33.32.156'}
    r = c.req('POST', '/confirm', {'csrf': c.form_csrf, 'code': '123456'})
    assert r.status == 200 and 'Banned now' in r.text
    assert [(x['kind'], x['cid']) for x in outbox(hp)] == [('confirm', req['cid'])]
    assert c.req('POST', '/change', {'csrf': 'forged', 'action': 'ban', 'jail': 'sshd', 'ip': '8.8.8.8'}).status == 403


def test_behind_a_local_proxy_the_forwarded_address_counts_only_when_trusted(hp):
    c = Client(hp)
    c.ask()
    assert {r[0] for r in hp.db().execute("SELECT ip FROM audit")} <= {'127.0.0.1'}
    hp.C['TRUST_PROXY'] = '1'
    c2 = Client(hp)
    c2.req('GET', '/login', headers={'X-Forwarded-For': '198.51.100.1, 203.0.113.50'})
    c2.req('POST', '/login', {'csrf': c2.form_csrf, 'email': ADMIN}, headers={'X-Forwarded-For': '198.51.100.1, 203.0.113.50'})
    c2.req('POST', '/login', {'csrf': c2.form_csrf, 'email': ADMIN}, headers={'X-Forwarded-For': 'not-an-address'})
    ips = {r[0] for r in hp.db().execute("SELECT ip FROM audit")}
    assert '203.0.113.50' in ips and '198.51.100.1' not in ips and 'not-an-address' not in ips


def test_mail_changes_need_a_code_and_the_app_password_never_reaches_the_panel_database(hp):
    c = Client(hp)
    c.login()
    outbox(hp)
    c.req('GET', '/mail')
    r = c.req('POST', '/change', {'csrf': c.form_csrf, 'action': 'smtp', 'host': 'smtp.gmail.com', 'port': '587',
                                  'user': 'ops@example.com', 'secret': 'abcd efgh ijkl mnop'})
    assert r.status == 200 and 'Confirm: <b>send the mail as ops@example.com through smtp.gmail.com:587 with the new app' in r.text
    req = outbox(hp)[0]
    assert req['secret'] == 'abcdefghijklmnop' and 'new_secret' not in req['change']
    dump = '\n'.join(hp.db().iterdump())
    assert 'abcdefghijklmnop' not in dump and 'abcd efgh' not in dump
    for form in ({'action': 'smtp', 'host': 'smtp.gmail.com', 'port': '22', 'user': 'ops@example.com'},
                 {'action': 'smtp', 'host': 'x;id', 'port': '587', 'user': 'ops@example.com'},
                 {'action': 'recipient-add', 'level': 'l7', 'email': 'a@example.com'},
                 {'action': 'recipient-add', 'level': 'l2', 'email': 'not an address'},
                 {'action': 'recipient-remove', 'level': 'l2', 'id': '../../etc'}):
        assert c.req('POST', '/change', dict({'csrf': c.form_csrf}, **form)).status == 400, form
    r = c.req('POST', '/change', {'csrf': c.form_csrf, 'action': 'recipient-add', 'level': 'l3', 'email': 'cto@example.com'})
    assert r.status == 200 and 'L3 (P1 Critical only)' in r.text
    assert c.req('POST', '/mail/test', {'csrf': c.form_csrf}).status == 200
    # two outbox files in the same millisecond sort by their random part: the order is not the order written
    assert 'test-mail' in [x['kind'] for x in outbox(hp)]


def test_the_live_gauges_come_from_proc_and_need_a_session(hp):
    c = Client(hp)
    assert c.req('GET', '/api/host').status == 401
    c.login()
    r = c.req('GET', '/api/host')
    d = json.loads(r.text)
    assert r.status == 200 and d['cpus'] >= 1


def test_sidebar_counts_are_on_every_page_and_new_items_clear_once_seen(hp):
    t = time.time()
    json.dump({'site': 'x', 'generated': t, 'open_problems': [{'key': 'disk', 'subject': 'Disk 91%', 'at': t}],
               'advisories': [{'id': 'ab12cd34', 'tier': 'Critical', 'name': 'openssl'}],
               'gui': {'ban_log': [{'at': t - 60, 'jail': 'sshd', 'ip': '45.33.32.156'}, {'at': t - 120, 'jail': 'sshd', 'ip': '8.8.8.8'}],
                       'events': [{'at': t - 30, 'text': 'x'}], 'bulletins': [{'at': t - 10, 'made': ['openssl'], 'title': 'USN'}]}},
              open(hp.C['STATUS_FILE'], 'w'))
    c = Client(hp)
    assert c.req('GET', '/api/badges').status == 401
    c.login()
    b = json.loads(c.req('GET', '/api/badges').text)
    assert b == {'overview': [1, 'crit'], 'vulns': [1, 'crit'], 'threats': [2, 'warn'], 'integrity': [1, 'warn'],
                 'bulletins': [1, 'crit']}
    page = c.req('GET', '/classic').text                       # the pages without script show the same numbers
    assert 'data-badge="threats">2</span>' in page and 'data-badge="overview">1</span>' in page
    b = json.loads(c.req('GET', '/api/seen?tab=threats').text)
    assert b['threats'][0] == 0 and b['overview'][0] == 1        # seen: new bans clear, open problems stay
    c.req('GET', '/api/seen?tab=overview')                       # not a new-item count: nothing to mark
    assert json.loads(c.req('GET', '/api/badges').text)['overview'][0] == 1
    c.req('GET', '/bans')
    assert 'data-badge="threats" hidden' in c.req('GET', '/classic').text


def test_audit_060_chart_tooltips_escape_what_they_show():
    """Finding 4 (the dashboard side): ECharts puts a tooltip formatter's string into the page as
    HTML; the bulletins chart returned the bulletin title as it was."""
    js = open(os.path.join(HERE, 'static', 'app.js'), encoding='utf-8').read()
    formatters = re.findall(r'tooltip: \{[^{}]*formatter: ([^,}]+)', js)
    assert formatters and all('esc(' in f for f in formatters), formatters
    assert "'<': '&lt;'" in js


# ---------------------------------------------------------------- behind a proxy under a prefix (0.6.0)

class PrefixClient(Client):
    """The browser behind a proxy that serves the panel at /host-guard/."""

    def req(self, method, path, form=None, headers=None):
        return super().req(method, path if path.startswith('/host-guard') else '/host-guard' + path, form, headers)


def test_base_path_serves_only_under_its_prefix_and_writes_it_everywhere(hp):
    hp.C['BASE_PATH'] = '/host-guard'
    try:
        raw = Client(hp)
        assert raw.req('GET', '/').status == 404 and raw.req('GET', '/login').status == 404
        r = raw.req('GET', '/host-guard')
        assert r.status == 301 and r.headers['Location'] == '/host-guard/'
        c = PrefixClient(hp)
        page = c.req('GET', '/login').text
        assert 'data-base="/host-guard"' in page and 'action="/host-guard/login"' in page
        assert not re.search(r'(href|action|src)="/(?!host-guard/)', page)
        r = c.login()
        assert r.status == 303 and r.headers['Location'].startswith('/host-guard/')
        sc = ' '.join(r.headers.get_all('Set-Cookie'))
        assert 'Path=/host-guard/' in sc and 'Path=/;' not in sc
        home = c.req('GET', '/')
        assert home.status == 200 and 'Sign out' in home.text
        assert not re.search(r'(href|action|src)="/(?!host-guard/)', home.text)
        assert c.req('GET', '/static/app.js').status == 200
    finally:
        hp.C['BASE_PATH'] = ''


def test_the_dashboard_script_prefixes_every_call():
    js = open(os.path.join(HERE, 'static', 'app.js'), encoding='utf-8').read()
    assert "const BASE = document.documentElement.dataset.base || ''" in js
    assert not re.search(r"(?<!BASE \+ )['\"`]/(change|sources|mail|api|login|logout)", js)


def test_the_dashboard_script_parses():
    """A script that does not parse leaves the dashboard on Loading (0.6.0: BASE redeclared B)."""
    import shutil
    import subprocess
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed here (the red team checks it in a browser)')
    r = subprocess.run([node, '--check', os.path.join(HERE, 'static', 'app.js')], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize('bad', ['host-guard', '/a/b', '/../x', '/X', '/' + 'a' * 41, '/a b'])
def test_a_bad_base_path_stops_the_panel(hp, bad):
    hp.C['BASE_PATH'] = bad
    try:
        with pytest.raises(SystemExit):
            hp.make_server()
    finally:
        hp.C['BASE_PATH'] = ''


def test_audit_060_base_path_has_no_prefix_bypass_open_redirect_or_weaker_page(hp):
    """Audit of BASE_PATH: lookalike, doubled, encoded and dot paths; redirects; CSP and SRI of the
    rewritten dashboard; the cookie path; Origin behind the proxy's Host."""
    hp.C.update(BASE_PATH='/host-guard', ALLOWED_HOSTS='fleet.example.com')
    try:
        raw = Client(hp, host='fleet.example.com')
        for p in ('/host-guard-x/', '/host-guardx', '/HOST-GUARD/', '/x/host-guard/api/status', '/host-guard%2Fapi/status',
                  '/api/status', '/static/app.js'):
            assert raw.req('GET', p).status == 404, p
        r = raw.req('GET', '/host-guard?next=//evil.example')
        assert r.status == 301 and r.headers['Location'] == '/host-guard/'
        assert Client(hp, host='evil.example').req('GET', '/host-guard/login').status == 400
        c = PrefixClient(hp, host='fleet.example.com')
        r = c.login()
        assert all(v.startswith('/host-guard/') for k, v in r.headers.items() if k.lower() == 'location')
        assert all('Path=/host-guard/;' in x for x in r.headers.get_all('Set-Cookie'))
        home = c.req('GET', '/')
        csp = home.headers['Content-Security-Policy']
        assert "script-src 'self'" in csp and 'unsafe' not in csp
        scripts = re.findall(r'<script src="([^"]+)" integrity="(sha384-[^"]+)"', home.text)
        assert len(scripts) == 2 and all(s.startswith('/host-guard/static/') for s, _ in scripts)
        for src, sri in scripts:                          # the hash still matches the bytes served under the prefix
            import base64
            import hashlib
            body = c.req('GET', src.split('?')[0]).text.encode('utf-8')
            assert 'sha384-' + base64.b64encode(hashlib.sha384(body).digest()).decode() == sri
        for p in ('/host-guard/../api/status', '/host-guard/%2e%2e/api/status'):
            assert c.req('GET', p).status == 404, p      # dot paths are no route, nothing outside is reached
        csrf = re.search(r'name="csrf" value="([^"]+)"', home.text).group(1)
        assert c.req('POST', '/logout', {'csrf': csrf}, headers={'Origin': 'https://evil.example'}).status == 403
        assert c.req('POST', '/logout', {'csrf': csrf}, headers={'Origin': 'https://fleet.example.com'}).status == 303
    finally:
        hp.C.update(BASE_PATH='', ALLOWED_HOSTS='')


def test_audit_060_the_behind_edgeshell_settings_in_the_docs_start_the_panel(hp, tmp_path, monkeypatch):
    """The documented panel.conf for EdgeShell had a comment after BIND=, which became part of the
    value: the panel refused to start (fails closed, but the documented setup did not work)."""
    doc = open(os.path.join(os.path.dirname(HERE), 'docs', 'PANEL.md'), encoding='utf-8').read()
    block = doc.split('### Behind EdgeShell', 1)[1].split('```', 2)[1]
    conf = tmp_path / 'panel.conf'
    conf.write_text(block)
    got = hp.read_kv(str(conf))
    hp.ipaddress.ip_address(got['BIND'])
    assert hp.BASE_RE.fullmatch(got['BASE_PATH']) and got['TRUST_PROXY'] == '0' and ' ' not in got['ALLOWED_HOSTS']


# ---------------------------------------------------------------- 0.7: a session is bound to its browser
def test_a_session_used_from_another_browser_is_reported_and_still_works_in_observe(hp):
    assert hp.C['SESSION_BIND'] == 'observe'                                 # the default after an upgrade
    c = Client(hp)
    c.login()
    outbox(hp)
    assert 'Sign out' in c.req('GET', '/').text
    assert outbox(hp) == []                                                  # the same browser: nothing to say
    r = c.req('GET', '/', headers={'User-Agent': 'curl/8.5.0 (another machine)'})
    assert 'Sign out' in r.text
    items = outbox(hp)
    assert [(x['kind'], x['email'], x['enforced']) for x in items] == [('session-replay', ADMIN, False)]
    c.req('GET', '/', headers={'User-Agent': 'curl/8.5.0 (another machine)'})
    assert outbox(hp) == []                                                  # one notice per session


def test_with_session_bind_enforce_a_replayed_session_ends(hp):
    hp.C['SESSION_BIND'] = 'enforce'
    c = Client(hp)
    c.login()
    outbox(hp)
    r = c.req('GET', '/api/status', headers={'User-Agent': 'python-requests/2 (stolen cookie)'})
    assert r.status == 401
    assert [(x['kind'], x['enforced']) for x in outbox(hp)] == [('session-replay', True)]
    assert 'name="email"' in c.req('GET', '/').text                          # gone for the real browser too


def test_session_bind_off_changes_nothing(hp):
    hp.C['SESSION_BIND'] = 'off'
    c = Client(hp)
    c.login()
    outbox(hp)
    assert 'Sign out' in c.req('GET', '/', headers={'User-Agent': 'other'}).text and outbox(hp) == []
