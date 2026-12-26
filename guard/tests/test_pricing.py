"""The cost report off AWS (0.7.1): each provider priced from its own official source, using
answers recorded from those sources (guard/tests/data/prices/SOURCES.txt), only official hosts
asked, a day's cache, the last known price when a source is down, the price an admin entered,
and no AWS word or AWS idea anywhere but on AWS."""
import importlib.util
import json
import os
import sys
import time
import urllib.parse

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(HERE, 'tests', 'data', 'prices')


@pytest.fixture
def hg(tmp_path, monkeypatch):
    monkeypatch.setenv('HOSTGUARD_CONF', str(tmp_path / 'none.conf'))
    monkeypatch.setenv('HG_STATE_DIR', str(tmp_path / 'state'))
    monkeypatch.setenv('HG_MAIL_TO', 'ops@example.com')
    monkeypatch.setenv('HG_CLOUD', 'other')
    monkeypatch.setenv('HG_PYCACHE', str(tmp_path / 'pycache'))
    monkeypatch.setenv('HG_ENV_FILE', str(tmp_path / 'env'))
    spec = importlib.util.spec_from_file_location('hostguard', os.path.join(HERE, 'hostguard.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.DMI = str(tmp_path / 'no-dmi')
    mod._public_names = lambda wait=3.0: []
    mod.ebs_gb = lambda: 25.0
    return mod


@pytest.fixture
def P(hg):
    return hg.pricing_module()


def recorded(name):
    with open(os.path.join(DATA, name), 'rb') as f:
        return f.read()


ANSWERS = {
    ('prices.azure.com', '/api/retail/prices'): 'azure-retail-Standard_D2s_v5-westeurope.json',
    ('apexapps.oracle.com', '/pls/apex/cetools/api/v1/products/'): 'oracle-cetools-products.json',
    ('api.linode.com', '/v4/linode/types'): 'linode-types.json',
    ('api.vultr.com', '/v2/plans'): 'vultr-plans.json',
    ('api.ovh.com', '/1.0/order/catalog/public/vps'): 'ovh-catalog-vps-IE.json',
    ('api.digitalocean.com', '/v2/sizes'): 'digitalocean-sizes.json',
    ('api.hetzner.cloud', '/v1/server_types'): 'hetzner-server-types.json',
    ('cloudbilling.googleapis.com', '/v1/services/6F81-5844-456A/skus'): 'gcp-billing-skus-compute.json',
}


def serve(hg, monkeypatch, asked, fail=False):
    def fetch(url, data=None, timeout=60, headers=None, accept='application/json', limit=None, public_only=False,
              hosts=None, keep_root=False):
        u = urllib.parse.urlsplit(url)
        asked.append({'url': url, 'headers': headers or {}, 'public_only': public_only, 'limit': limit, 'hosts': hosts,
                      'keep_root': keep_root})
        if fail:
            raise OSError('unreachable')
        assert u.scheme == 'https' and public_only and hosts == (u.hostname,), url
        assert keep_root or not headers                    # a key is never handed to the unprivileged child
        return recorded(ANSWERS[(u.hostname, u.path)])
    monkeypatch.setattr(hg, 'fetch', fetch)


def on(hg, P, monkeypatch, cloud, mtype='', region='', cpus=2, mem=3.8, **extra):
    hg._CLOUD.clear()
    hg._CLOUD.update({'cloud': cloud, 'type': mtype, 'region': region, **extra})
    monkeypatch.setattr(P, 'local_size', lambda _hg: (cpus, mem))


def report(hg):
    text, e = hg.cost_text()
    return text, e


def no_aws(text, e):
    assert 'AWS' not in text and not any(w in ' '.join(e['ideas']) for w in ('Graviton', 'Lightsail', 'Savings Plans'))


def test_azure_from_the_retail_prices_api_with_its_reservations(hg, P, monkeypatch):
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, 'azure', 'Standard_D2s_v5', 'westeurope')
    text, e = report(hg)
    assert e['priced'] and e['lines'] == {'instance (compute only)': round(0.115 * 730, 2)}
    assert 'Azure Retail Prices API (prices.azure.com)' in text and 'westeurope' in text
    ideas = ' '.join(e['ideas'])
    assert 'A 1 year reservation of Standard_D2s_v5: $51.83 a month' in ideas and '3 years' in ideas
    q = urllib.parse.unquote(asked[0]['url'])
    assert "armSkuName eq 'Standard_D2s_v5'" in q and "armRegionName eq 'westeurope'" in q
    no_aws(text, e)


def test_azure_names_from_the_metadata_service_are_checked_before_they_go_into_a_filter(hg, P, monkeypatch):
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, 'azure', "Standard_B2s' or 1 eq 1 or 'x", 'westeurope')
    _, e = report(hg)
    assert asked == [] and not e['priced']


def test_oracle_from_its_public_price_list_per_ocpu_and_gb(hg, P, monkeypatch):
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, 'oci', 'VM.Standard.E4.Flex', 'eu-frankfurt-1', cpus=2, mem=15.6, ocpus=1, memory_gb=16)
    text, e = report(hg)
    assert e['lines'] == {'instance (compute only)': round(1 * 730 * 0.025 + 16 * 730 * 0.0015, 2)}
    assert 'Oracle Cloud price list (apexapps.oracle.com)' in text and 'prices of 2026-12-10' in text
    ideas = ' '.join(e['ideas'])
    assert 'Ampere' in ideas and 'arm64' in ideas                      # A1: its free monthly hours make it cheaper
    no_aws(text, e)


def test_oracle_free_tier_hours_are_counted(P):
    tiers = [(0, 3000, 0.0), (3000, 1e18, 0.01)]
    assert P.tiered(2 * 730, tiers) == 0.0 and round(P.tiered(5 * 730, tiers), 2) == round((3650 - 3000) * 0.01, 2)


@pytest.mark.parametrize('cloud,cpus,mem,plan,month,cur', [
    ('linode', 1, 1.9, 'Linode 2GB', 12.0, 'USD'),
    ('vultr', 2, 3.8, 'vc2-2c-4gb', 20.0, 'USD'),
    ('ovh', 4, 7.6, 'VPS-1 2026', 8.09, 'EUR'),
])
def test_vps_plans_from_the_providers_public_lists_matched_by_size(hg, P, monkeypatch, cloud, cpus, mem, plan, month, cur):
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, cloud, cpus=cpus, mem=mem)
    text, e = report(hg)
    assert e['priced'] and e['instance_type'] == plan and e['lines'] == {'plan (disk and transfer included)': month}
    assert e['currency'] == cur and P.SOURCES[cloud][2] in text and 'matched by size' in text
    assert all(urllib.parse.urlsplit(a['url']).hostname == P.SOURCES[cloud][2] for a in asked)
    no_aws(text, e)


def test_instance_type_names_the_plan_exactly(hg, P, monkeypatch):
    serve(hg, monkeypatch, [])
    on(hg, P, monkeypatch, 'vultr', cpus=2, mem=3.8)
    hg.C['INSTANCE_TYPE'] = 'vhf-2c-4gb'
    _, e = report(hg)
    assert e['lines'] == {'plan (disk and transfer included)': 24.0}
    assert 'vc2-2c-4gb' in ' '.join(e['ideas']) and '$20.00' in ' '.join(e['ideas'])   # the same size, cheaper


def test_with_low_use_a_smaller_plan_of_the_same_provider_is_suggested(hg, P, monkeypatch):
    serve(hg, monkeypatch, [])
    on(hg, P, monkeypatch, 'linode', cpus=2, mem=3.8)
    t0 = time.time() - 3600
    hg.save({'mem_total_mb': 3900, 'samples': [{'t': t0, 'cpu': 5.0, 'mem': 20.0, 'rx': 0, 'tx': 0, 'disk_gb': 8.0},
                                               {'t': t0 + 600, 'cpu': 9.0, 'mem': 22.0, 'rx': 0, 'tx': 0, 'disk_gb': 8.0}]},
            'usage.json')
    _, e = report(hg)
    assert e['instance_type'] == 'Linode 4GB'
    assert any(i.startswith('Smaller: peak CPU 9.0%') and 'Linode 2GB' in i for i in e['ideas'])


@pytest.mark.parametrize('cloud,key,mtype,region,cpus,mem,expect', [
    ('digitalocean', 'DO_TOKEN', '', '', 2, 3.8, ('plan (disk and transfer included)', 24.0)),
    ('hetzner', 'HETZNER_TOKEN', '', '', 2, 3.7, ('plan (disk and transfer included)', 4.51)),
    ('gcp', 'GCP_BILLING_KEY', 'e2-medium', 'europe-west1-b', 2, 3.9,
     ('instance (compute only)', round((1 * 0.02181159 + 4 * 0.00292353) * 730, 2))),
])
def test_providers_whose_api_needs_a_key_use_it_only_from_env_and_only_in_a_header(hg, P, monkeypatch, cloud, key, mtype,
                                                                                    region, cpus, mem, expect):
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, cloud, mtype, region, cpus=cpus, mem=mem)
    text, e = report(hg)
    assert not e['priced'] and asked == [] and key in text and 'hostguard setup' in text
    hg.C[key] = 'read-only-test-key-123'
    hg.save({}, 'pricing.json')
    text, e = report(hg)
    assert e['priced'] and list(e['lines'].items()) == [expect]
    assert all('read-only-test-key-123' not in a['url'] for a in asked)
    assert any('read-only-test-key-123' in ' '.join(a['headers'].values()) for a in asked)
    assert 'read-only-test-key-123' not in text and 'read-only-test-key-123' not in json.dumps(hg.load('pricing.json'))
    no_aws(text, e)


def test_hetzners_arm_plan_is_named_and_deprecated_plans_are_left_out(P):
    plans = P.plans_hetzner(json.loads(recorded('hetzner-server-types.json')))
    names = [p['name'] for p in plans]
    assert 'cax11 (arm64)' in names and 'cx11' not in names


def test_a_days_cache_then_the_last_known_price_when_the_source_is_down(hg, P, monkeypatch):
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, 'vultr', cpus=2, mem=3.8)
    report(hg)
    report(hg)
    assert len(asked) == 1                                                  # read once a day
    cache = hg.load('pricing.json')
    for v in cache.values():
        v['at'] -= 2 * 86400
    hg.save(cache, 'pricing.json')
    serve(hg, monkeypatch, asked, fail=True)
    text, e = report(hg)
    assert e['priced'] and 'last known price, of' in text and 'could not be read today' in text and not e['live_prices']


def test_a_source_down_with_nothing_known_asks_for_a_price(hg, P, monkeypatch):
    serve(hg, monkeypatch, [], fail=True)
    on(hg, P, monkeypatch, 'linode')
    text, e = report(hg)
    assert not e['priced'] and 'could not be read' in text and 'hostguard setup --provider' in text


@pytest.mark.parametrize('junk', [b'[]', b'{"data": "x"}', b'{"data": [{"price": {"monthly": "NaN"}, "vcpus": 2, "memory": 4096}]}',
                                  b'{"data": [{"price": {"monthly": 1e999}, "vcpus": "two", "memory": null}]}', b'not json',
                                  b'{"data": [[1, 2]], "plans": {"a": 1}}'])
def test_odd_answers_never_crash_the_report(hg, P, monkeypatch, junk):
    monkeypatch.setattr(hg, 'fetch', lambda *a, **k: junk)
    on(hg, P, monkeypatch, 'linode')
    text, e = report(hg)
    assert not e['priced'] and '== Running cost' in text


def test_providers_without_a_price_list_use_the_price_an_admin_entered(hg, P, monkeypatch, tmp_path):
    monkeypatch.setattr(hg, 'CONF', str(tmp_path / 'guard.conf'))
    serve(hg, monkeypatch, [])
    on(hg, P, monkeypatch, 'contabo')
    text, e = report(hg)
    assert not e['priced'] and 'hostguard setup' in text
    assert P.setup(hg, ['--provider', 'Example VPS', '--monthly', '7.50', '--currency', 'EUR']) == 0
    assert P.setup(hg, ['--monthly', 'lots']) == 2 and P.setup(hg, ['--provider', 'x;rm', '--monthly', '1']) == 2
    text, e = report(hg)
    assert e['priced'] and 'price you entered for Example VPS' in text and 'EUR 7.50 a month' in text
    assert 'PRICE_MONTH=7.5' in (tmp_path / 'guard.conf').read_text()
    no_aws(text, e)


def test_a_price_from_before_0_7_1_still_counts(hg, P, monkeypatch):
    on(hg, P, monkeypatch, 'other')
    hg.C['PRICE_HOUR'] = '0.0329'
    text, e = report(hg)
    assert e['priced'] and e['month'] == round(0.0329 * 730, 2) and 'price you entered' in text


def test_setup_check_tells_the_installer_whether_to_ask(hg, P, monkeypatch):
    on(hg, P, monkeypatch, 'linode')
    assert P.setup(hg, ['--check']) == 0
    on(hg, P, monkeypatch, 'hostinger')
    assert P.setup(hg, ['--check']) == 3
    on(hg, P, monkeypatch, 'hetzner')
    assert P.setup(hg, ['--check']) == 3
    hg.C['HETZNER_TOKEN'] = 'x' * 20
    assert P.setup(hg, ['--check']) == 0


def test_only_official_hosts_capped_and_public_only(P):
    assert set(P.SOURCES) == set(P.LIMITS) and all(v <= 24 << 20 for v in P.LIMITS.values())
    src = open(os.path.join(HERE, 'pricing.py'), encoding='utf-8').read()
    assert "url = f'https://{host}{path}'" in src and 'public_only=True' in src


def test_the_cli_routes_setup(hg, tmp_path):
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(HERE, 'hostguard.py'), 'setup', '--check'], capture_output=True, text=True,
                       env=dict(os.environ, HOSTGUARD_CONF='/nonexistent', HG_STATE_DIR=str(tmp_path), HG_CLOUD='hostinger',
                                HG_DMI='/nonexistent'))
    assert r.returncode == 3


# ---------------------------------------------------------------- release audit 0.7.1 (docs/audits/0.7.1.md)
def test_audit_071_a_redirect_never_leaves_the_official_host_and_never_carries_a_key(hg):
    import urllib.error
    import urllib.request
    req = urllib.request.Request('https://api.digitalocean.com/v2/sizes',
                                 headers={'Authorization': 'Bearer SECRET', 'X-goog-api-key': 'K', 'Accept': 'x'})
    locked = hg._PublicRedirect(('api.digitalocean.com',))
    with pytest.raises(urllib.error.URLError):
        locked.redirect_request(req, None, 302, 'Found', {}, 'https://evil.example/x')
    free = hg._PublicRedirect()
    new = free.redirect_request(req, None, 302, 'Found', {}, 'https://other.example/x')
    assert not {h.lower() for h in new.headers} & {'authorization', 'x-goog-api-key'}
    same = locked.redirect_request(req, None, 302, 'Found', {}, 'https://api.digitalocean.com/v2/sizes?page=2')
    assert 'Bearer SECRET' in same.headers.values()
    with pytest.raises(ValueError):
        hg.fetch('https://evil.example/', public_only=True, hosts=('api.vultr.com',))


def test_audit_071_a_bad_price_on_the_installer_never_stops_the_install():
    text = open(os.path.join(HERE, 'install.sh'), encoding='utf-8').read()
    i = text.index('hostguard setup --provider')
    assert '|| echo "  price not saved' in text[i:i + 300]


def test_audit_071_an_entered_price_overrides_the_list_and_is_refused_on_aws(hg, P, monkeypatch, tmp_path):
    monkeypatch.setattr(hg, 'CONF', str(tmp_path / 'guard.conf'))
    asked = []
    serve(hg, monkeypatch, asked)
    on(hg, P, monkeypatch, 'vultr', cpus=2, mem=3.8)
    assert P.setup(hg, ['--provider', 'Vultr reseller', '--monthly', '15']) == 0
    text, e = report(hg)
    assert asked == [] and e['month'] == 15.0 and 'price you entered for Vultr reseller' in text
    on(hg, P, monkeypatch, 'aws', 't3.small', 'eu-central-1')
    assert P.setup(hg, ['--monthly', '5']) == 2


def test_audit_071_google_pages_are_read_one_by_one_and_dropped(hg, P, monkeypatch):
    pages = []

    def fetch(url, **kw):
        pages.append(url)
        n = len(pages)
        body = {'skus': [{}] * 50, 'nextPageToken': f'p{n}'}
        if n == 3:
            body = json.loads(recorded('gcp-billing-skus-compute.json'))
            body['nextPageToken'] = 'more'
        return json.dumps(body).encode()
    monkeypatch.setattr(hg, 'fetch', fetch)
    on(hg, P, monkeypatch, 'gcp', 'e2-medium', 'europe-west1-b', cpus=2, mem=3.9)
    hg.C['GCP_BILLING_KEY'] = 'k' * 20
    _, e = report(hg)
    assert e['priced'] and len(pages) == 3                                # stops once both prices are found


@pytest.mark.parametrize('shape,fam', [('VM.Standard.E6.Flex', 'E6'), ('VM.Standard3.Flex', 'X9'), ('VM.Standard.A2.Flex', 'A2'),
                                       ('VM.Standard.E2.1.Micro', None)])
def test_audit_071_current_oracle_shapes_are_priced(hg, P, monkeypatch, shape, fam):
    serve(hg, monkeypatch, [])
    on(hg, P, monkeypatch, 'oci', shape, 'eu-frankfurt-1', cpus=2, mem=7.6, ocpus=1, memory_gb=8)
    _, e = report(hg)
    assert e['priced']
    if fam is None:
        assert e['month'] == 0.0 and 'Always Free' in e['instance_type']
    else:
        rates = P.oci_rates(json.loads(recorded('oracle-cetools-products.json')))
        assert e['month'] == round(P.oci_month(rates, fam, 1, 8), 2)                  # the metadata's OCPUs


def test_audit_071_google_custom_types_and_predefined_descriptions(P):
    data = {'skus': [{'description': 'N1 Predefined Instance Core running in Americas', 'serviceRegions': ['us-central1'],
                      'category': {'usageType': 'OnDemand'},
                      'pricingInfo': [{'pricingExpression': {'tieredRates': [{'unitPrice': {'units': '0', 'nanos': 31611000}}]}}]},
                     {'description': 'N2D AMD Instance Ram running in Americas', 'serviceRegions': ['us-central1'],
                      'category': {'usageType': 'OnDemand'},
                      'pricingInfo': [{'pricingExpression': {'tieredRates': [{'unitPrice': {'units': '0', 'nanos': 3698000}}]}}]}]}
    assert P.gcp_rates(data, 'n1', 'us-central1')[0] == 0.031611
    assert P.gcp_rates(data, 'n2d', 'us-central1')[1] == 0.003698
    m = P.GCP_TYPE.fullmatch('n2-custom-4-8192')
    assert m and m.group(2) == '4' and m.group(3) == '8192'


def test_audit_071_text_from_a_price_list_or_metadata_is_cleaned(hg, P, monkeypatch):
    data = json.loads(recorded('oracle-cetools-products.json'))
    data['lastUpdated'] = '2026\n<b>x'
    monkeypatch.setattr(hg, 'fetch', lambda *a, **k: json.dumps(data).encode())
    on(hg, P, monkeypatch, 'oci', 'VM.Standard.E4.Flex', 'eu\nfrankfurt<1>', ocpus=1, memory_gb=8)
    text, e = report(hg)
    assert '\n<b>' not in text and '<1>' not in text
