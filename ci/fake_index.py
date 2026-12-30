#!/usr/bin/env python3
"""A stand-in for PyPI and GitHub for ci/autoupdate.sh: made-up newer versions of the wheel under
test, each a real wheel with its own RECORD, served with a PyPI-style JSON API, a provenance record
naming this repository's release workflow and the exact file, and a GitHub releases API.

    fake_index.py build DIST_WHEEL OUTDIR     makes N1..N5 from the wheel (see VARIANTS)
    fake_index.py expose OUTDIR V [V ...]     which versions the index lists from now on
    fake_index.py serve OUTDIR PORT           127.0.0.1 only

The variants (patch numbers above the version under test):
    +100 good        +101 installs but is unhealthy (hostguard status fails)
    +102 served with different bytes than PyPI's hash     +103 no GitHub release
    +104 good (for the automatic update)
"""
import base64
import hashlib
import http.server
import json
import os
import re
import sys
import time
import zipfile

REPO = '855princekumar/host-guard'
VARIANTS = {100: 'good', 101: 'unhealthy', 102: 'tampered', 103: 'no-github', 104: 'good'}


def rec(data):
    return 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()


def rebuild(src, version, kind, out):
    with zipfile.ZipFile(src) as z:
        files = {n: z.read(n) for n in z.namelist() if not n.endswith('/RECORD')}
        old = next(n.split('/')[0] for n in z.namelist() if n.endswith('.dist-info/RECORD'))
    new_files = {}
    for n, b in files.items():
        if n.startswith(old + '/'):
            n = f'host_guard-{version}.dist-info/' + n[len(old) + 1:]
            if n.endswith('/METADATA'):
                b = re.sub(rb'(?m)^Version: .*$', f'Version: {version}'.encode(), b)
        if n == 'host_guard/payload/VERSION':
            b = (version + '\n').encode()
        if n == 'host_guard/payload/guard/conf/sysctl-hardening.conf':
            b += f'\n# fake release {version}\n'.encode()
        if n == 'host_guard/payload/guard/hostguard.py' and kind == 'unhealthy':
            assert b"'status': status," in b
            b = b.replace(b"'status': status,", b"'status': lambda: sys.exit(3),")
        new_files[n] = b
    record = ''.join(f'{n},{rec(b)},{len(b)}\n' for n, b in new_files.items())
    record += f'host_guard-{version}.dist-info/RECORD,,\n'
    path = os.path.join(out, f'host_guard-{version}-py3-none-any.whl')
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, b in new_files.items():
            z.writestr(n, b)
        z.writestr(f'host_guard-{version}.dist-info/RECORD', record)
    return path


def build(wheel, out):
    os.makedirs(out, exist_ok=True)
    v = re.match(r'host_guard-(\d+\.\d+\.\d+)-', os.path.basename(wheel)).group(1)
    maj, mi, pa = (int(x) for x in v.split('.'))
    cat = {}
    data = open(wheel, 'rb').read()
    open(os.path.join(out, os.path.basename(wheel)), 'wb').write(data)
    cat[v] = {'file': os.path.basename(wheel), 'sha256': hashlib.sha256(data).hexdigest(), 'kind': 'current'}
    for step, kind in VARIANTS.items():
        nv = f'{maj}.{mi}.{pa + step}'
        path = rebuild(wheel, nv, kind, out)
        cat[nv] = {'file': os.path.basename(path), 'sha256': hashlib.sha256(open(path, 'rb').read()).hexdigest(),
                   'kind': kind}
    json.dump(cat, open(os.path.join(out, 'catalog.json'), 'w'), indent=1)
    json.dump(sorted(cat), open(os.path.join(out, 'exposed.json'), 'w'))
    print(' '.join(f'{k}={c["kind"]}' for k, c in cat.items()))


def serve(out, port):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, ctype='application/json'):
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            cat = json.load(open(os.path.join(out, 'catalog.json')))
            exposed = set(json.load(open(os.path.join(out, 'exposed.json'))))
            base = f'http://127.0.0.1:{port}'
            p = self.path
            if p == '/pypi/host-guard/json':
                # released just now, so the 24 h delay of automatic updates is really tested
                now = time.strftime('%Y-%m-%dT%H:%M:%S.000000Z', time.gmtime())
                rel = {v: [{'filename': c['file'], 'url': f'{base}/files/{c["file"]}',
                            'digests': {'sha256': c['sha256']}, 'yanked': False,
                            'upload_time_iso_8601': now}]
                       for v, c in cat.items() if v in exposed}
                return self.send(200, json.dumps({'releases': rel}).encode())
            m = re.fullmatch(r'/files/(host_guard-[\d.]+-py3-none-any\.whl)', p)
            if m:
                c = next((c for c in cat.values() if c['file'] == m.group(1)), None)
                if not c:
                    return self.send(404, b'{}')
                data = open(os.path.join(out, c['file']), 'rb').read()
                if c['kind'] == 'tampered':
                    data += b'\0'
                return self.send(200, data, 'application/octet-stream')
            m = re.fullmatch(r'/integrity/host-guard/([\d.]+)/([^/]+)/provenance', p)
            if m and m.group(1) in cat and cat[m.group(1)]['file'] == m.group(2):
                c = cat[m.group(1)]
                st = {'subject': [{'name': c['file'], 'digest': {'sha256': c['sha256']}}]}
                return self.send(200, json.dumps({'attestation_bundles': [{
                    'publisher': {'kind': 'GitHub', 'repository': REPO, 'workflow': 'release.yml'},
                    'attestations': [{'envelope': {'statement': base64.b64encode(json.dumps(st).encode()).decode()}}]}]}).encode())
            if p == f'/repos/{REPO}/releases/latest':
                return self.send(200, json.dumps({'tag_name': 'v' + max(cat, key=lambda v: [int(x) for x in v.split('.')]),
                                                  'body': 'made-up release notes, no safe-version floor'}).encode())
            m = re.fullmatch(rf'/repos/{REPO}/releases/tags/v([\d.]+)', p)
            if m and m.group(1) in cat and cat[m.group(1)]['kind'] != 'no-github':
                c = cat[m.group(1)]
                return self.send(200, json.dumps({'tag_name': f'v{m.group(1)}', 'draft': False, 'prerelease': False,
                                                  'assets': [{'name': c['file'], 'digest': 'sha256:' + c['sha256']}]}).encode())
            return self.send(404, b'{"message": "Not Found"}')

    http.server.ThreadingHTTPServer(('127.0.0.1', int(port)), H).serve_forever()


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'build':
        build(sys.argv[2], sys.argv[3])
    elif cmd == 'expose':
        json.dump(sys.argv[3:], open(os.path.join(sys.argv[2], 'exposed.json'), 'w'))
    elif cmd == 'serve':
        serve(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
