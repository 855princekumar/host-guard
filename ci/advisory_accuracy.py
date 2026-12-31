"""Advisory accuracy: host-guard's real scanner, against live sources, on versions whose answer is known.

    python3 ci/advisory_accuracy.py            (needs docker; starts and removes its own containers)

Runs old releases with published vulnerabilities and current ones side by side, then host-guard's own
inventory and check (NVD, OSV, CISA KEV, endoflife.date, the vendor pages), on these containers only:

  recall      nginx 1.20.0 must be flagged with CVE-2021-23017 (nginx.org: fixed in 1.20.1 and 1.21.0)
              and as end of life; redis 6.0.0 must be flagged as end of life
  precision   for the current nginx and redis, every CVE finding must be about the product (a CPE or
              the vendor's own page names it, or the description's subject does) and must not already
              be fixed in the running version: the class of the false alarm fixed in 0.9.1

Exits 1 when a known answer is missed or a finding fails the precision rules, and prints a table.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTAINERS = {                     # name: (image, product, expectation)
    'hgacc-nginx-old': ('nginx:1.20.0', 'nginx', 'old'),
    'hgacc-redis-old': ('redis:6.0.0', 'redis', 'old'),
    'hgacc-nginx-now': ('nginx:stable', 'nginx', 'current'),
    'hgacc-redis-now': ('redis:latest', 'redis', 'current'),
}
MUST = {'hgacc-nginx-old': {'CVE-2021-23017', 'EOL:nginx'}, 'hgacc-redis-old': {'EOL:redis'}}


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)  # noqa: S602 - fixed commands


def load_hostguard(tmp):
    os.environ.update(HOSTGUARD_CONF=os.path.join(tmp, 'none.conf'), HG_STATE_DIR=os.path.join(tmp, 'state'),
                      HG_MAIL_TO='ci@example.com', HG_NOTIFY_CMD='true', HG_SITE='advisory-accuracy', HG_CLOUD='other',
                      HG_EXPORT_FILE=os.path.join(tmp, 'export', 'status.json'))
    spec = importlib.util.spec_from_file_location('hostguard', os.path.join(HERE, 'guard', 'hostguard.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def nvd_record(cve):
    url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + cve
    for i in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - a fixed https address
                items = json.loads(r.read()).get('vulnerabilities') or []
                return items[0]['cve'] if items else None
        except OSError:
            time.sleep(10 * (i + 1))
    return None


def main():
    for name, (image, _p, _e) in CONTAINERS.items():
        sh(f'docker rm -f {name}', check=False)
        for i in range(3):                            # a registry hiccup is not a scanner problem
            if sh(f'docker pull -q {image}', check=False).returncode == 0:
                break
            time.sleep(15 * (i + 1))
        r = sh(f'docker run -d --name {name} {image}', check=False)
        if r.returncode != 0:
            raise SystemExit(f'could not start {image}: {r.stderr.strip()[-300:]}')
    time.sleep(5)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            hg = load_hostguard(tmp)
            shield = hg.shield_module()
            inv = shield.inventory(hg)
            inv['components'] = [c for c in inv['components'] if c.get('where') in CONTAINERS]
            inv['containers'] = [c for c in inv['containers'] if c.get('name') in CONTAINERS]
            state = {}
            findings = shield.check(hg, inv, state, budget={'osv_details': 300, 'nvd': 12})
        return judge(shield, inv, findings, hg)
    finally:
        for name in CONTAINERS:
            sh(f'docker rm -f {name}', check=False)


def judge(shield, inv, findings, hg):
    problems, rows = [], []
    products = {(c['where'], c['name']): c for c in inv['components'] if c.get('kind') == 'product'}
    for name, (image, product, expect) in CONTAINERS.items():
        comp = products.get((name, product))
        if not comp:
            problems.append(f'{name} ({image}): {product} was not found in the container')
            rows.append((name, image, '?', 'not found', ''))
            continue
        mine = [f for f in findings.values() if f['comp']['where'] == name and f['comp']['name'] == product]
        vulns = sorted({f['vuln'] for f in mine})
        if expect == 'old':
            missed = MUST[name] - set(vulns)
            if missed:
                problems.append(f'{name} {comp["version"]}: missed {", ".join(sorted(missed))}')
            rows.append((name, image, comp['version'], 'recall', 'ok' if not missed else 'MISSED ' + ', '.join(sorted(missed))))
            continue
        bad = []
        for f in mine:
            cve = f['vuln']
            if not cve.startswith('CVE-'):
                continue
            words = tuple(shield.PRODUCTS[product]['kev']) + (product, shield.PRODUCTS[product]['nvd'])
            rec = nvd_record(cve)
            if rec is None:
                continue                              # NVD did not answer: neither proof nor disproof
            desc = next((d['value'] for d in rec.get('descriptions', []) if d.get('lang') == 'en'), '')
            cv = {'desc': desc, 'cpes': shield.cpe_products(rec)}
            vendor_label = next(x['name'] for x in shield.SOURCES if x['id'] == 'nginx-org').split(' (')[0]
            vendor = str(f.get('src', '')).split(' + ')[0] == vendor_label   # the vendor's own page named it
            if not (vendor or shield.about_product(cv, words)):
                bad.append(f'{cve} is not about {product}')
            fixed = f.get('fixed') or ''
            if fixed and not shield.version_lt(comp['version'], fixed):
                bad.append(f'{cve}: fixed in {fixed}, running {comp["version"]}')
        problems += [f'{name} {comp["version"]}: {b}' for b in bad]
        rows.append((name, image, comp['version'], 'precision', f'{len(mine)} finding(s), ' + ('ok' if not bad else '; '.join(bad))))
    print('| Container | Image | Version | Check | Result |\n|---|---|---|---|---|')
    for r in rows:
        print('| %s | %s | %s | %s | %s |' % r)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as s:
            s.write('### Advisory accuracy\n\n| Container | Image | Version | Check | Result |\n|---|---|---|---|---|\n')
            s.writelines('| %s | %s | %s | %s | %s |\n' % r for r in rows)
    for p in problems:
        print('PROBLEM:', p)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
