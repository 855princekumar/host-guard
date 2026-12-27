"""host-guard 0.7.1: what the server costs, priced by the provider it actually runs on
(docs/COST.md). Loaded by hostguard.py like shield.py; every function takes the hostguard
module as `hg`. AWS keeps its own code path in hostguard.py (cost_estimate); this file prices
everything else, each from that provider's own official source:

    Azure          Retail Prices API (prices.azure.com), no key
    Oracle Cloud   the public price list (apexapps.oracle.com cetools), no key
    Linode         its public plan list (api.linode.com /v4/linode/types), no key
    Vultr          its public plan list (api.vultr.com /v2/plans), no key
    OVHcloud       its public VPS catalog (api.ovh.com /1.0/order/catalog/public/vps), no key
    Google Cloud   the Cloud Billing Catalog API, with a read-only API key (GCP_BILLING_KEY in .env)
    DigitalOcean   /v2/sizes, with a read-only token (DO_TOKEN in .env)
    Hetzner        /v1/server_types, with a read-only token (HETZNER_TOKEN in .env)
    anything else  the provider and monthly price an admin entered (hostguard setup)

Only those hosts are ever asked, over https with the certificate checked (public addresses
only, through every redirect), each answer capped in size and read defensively. A parsed
price list is cached for a day; when the source cannot be read, the last known price is used
and the report says so.
"""
import json
import os
import re
import sys
import time
import urllib.parse

# provider -> (name, the official source as the report names it, the only host asked)
SOURCES = {
    'azure': ('Azure', 'Azure Retail Prices API', 'prices.azure.com'),
    'oci': ('Oracle Cloud', 'Oracle Cloud price list', 'apexapps.oracle.com'),
    'linode': ('Linode (Akamai)', 'Linode plan list', 'api.linode.com'),
    'vultr': ('Vultr', 'Vultr plan list', 'api.vultr.com'),
    'ovh': ('OVHcloud', 'OVHcloud public catalog', 'api.ovh.com'),
    'gcp': ('Google Cloud', 'Cloud Billing Catalog API', 'cloudbilling.googleapis.com'),
    'digitalocean': ('DigitalOcean', 'DigitalOcean sizes API', 'api.digitalocean.com'),
    'hetzner': ('Hetzner', 'Hetzner Cloud API', 'api.hetzner.cloud'),
}
KEYS = {'gcp': 'GCP_BILLING_KEY', 'digitalocean': 'DO_TOKEN', 'hetzner': 'HETZNER_TOKEN'}
LIMITS = {'azure': 2 << 20, 'oci': 4 << 20, 'linode': 2 << 20, 'vultr': 2 << 20, 'ovh': 24 << 20, 'gcp': 16 << 20,
          'digitalocean': 2 << 20, 'hetzner': 2 << 20}
MONTH_H = 730.0
CACHE_S = 86400
GCP_COMPUTE = '6F81-5844-456A'                      # Compute Engine's service id in the Billing Catalog
GCP_PAGES = 12
GCP_SHARED = {'e2-micro': (0.25, 1.0), 'e2-small': (0.5, 2.0), 'e2-medium': (1.0, 4.0)}
SAFE_TEXT = re.compile(r'[^A-Za-z0-9 ._:/()+,-]')
AZ_SKU = re.compile(r'Standard_[A-Za-z0-9_]{1,40}')
AZ_REGION = re.compile(r'[a-z0-9]{2,40}')
# VM.Standard.E4.Flex -> E4, VM.Standard.A1.Flex -> A1, VM.Standard3.Flex -> X9 (as the price list names them)
OCI_SHAPE = re.compile(r'(?:VM|BM)\.Standard(?:\.([AE][0-9]{1,2})|(3))\.(?:Flex|\d{1,3})')
OCI_FREE = ('VM.Standard.E2.1.Micro',)
OCI_NAME = re.compile(r'(?:OCI - )?Compute - Standard - ([A-Z][0-9]{1,2})(?:(?: - | )(OCPU|Memory))?')
GCP_TYPE = re.compile(r'([a-z][a-z0-9]{1,4})-(?:standard|highmem|highcpu|micro|small|medium|custom)(?:-(\d{1,3}))?(?:-(\d{3,7}))?')
GCP_REGION = re.compile(r'[a-z]+-[a-z]+\d{1,2}')
CURRENCY = re.compile(r'[A-Z]{3}')
PROVIDER_TEXT = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()&-]{0,39}')


def clean(text, n=80):
    return SAFE_TEXT.sub('', str(text))[:n]


def num(v, default=None):
    """A finite non-negative number from a JSON value or a decimal string, else default."""
    try:
        x = float(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return x if x == x and 0 <= x < 1e9 else default


# ---------------------------------------------------------------- this machine
def local_size(hg):
    """(vCPUs, memory in GB as the plan would name it) of this machine."""
    cpus = os.cpu_count() or 1
    mem = hg._meminfo()
    return cpus, (mem[0] if mem else 0.0)


def fits(plan_mem, local_mem):
    """Does a plan of plan_mem GB look like this machine (the kernel sees 2 to 15% less)?"""
    return bool(plan_mem) and plan_mem * 0.80 <= local_mem <= plan_mem * 1.02


# ---------------------------------------------------------------- fetching (official hosts only)
def get(hg, provider, path, headers=None, keep_root=False):
    """One answer of a provider's official host. A redirect may not leave that host (a key in a
    header would go with it). A request carrying a key is made by root even with PRIV_SPLIT=1, so
    the key never reaches the unprivileged user."""
    host = SOURCES[provider][2]
    url = f'https://{host}{path}'
    body = hg.fetch(url, timeout=60, headers=headers, limit=LIMITS[provider], public_only=True, hosts=(host,),
                    keep_root=keep_root or bool(headers))
    data = json.loads(body.decode('utf-8', 'replace'))
    if not isinstance(data, (dict, list)):
        raise ValueError('not a price list')
    return data


class MissingKey(Exception):
    """A key the provider's price API needs is not set in .env."""


def secret(hg, provider):
    k = KEYS.get(provider)
    return (hg.C.get(k) or '') if k else ''


# ---------------------------------------------------------------- parsers (one per provider)
def plans_linode(data, region=''):
    out = []
    for t in (data.get('data') if isinstance(data, dict) else None) or []:
        if not isinstance(t, dict) or not isinstance(t.get('price'), dict):
            continue
        month = num(t['price'].get('monthly'))
        for rp in t.get('region_prices') or []:
            if isinstance(rp, dict) and region and rp.get('id') == region and num(rp.get('monthly')) is not None:
                month = num(rp.get('monthly'))
        vcpu, mem = num(t.get('vcpus')), num(t.get('memory'))
        if month is None or not vcpu or not mem or t.get('gpus'):
            continue
        out.append({'id': clean(t.get('id'), 40), 'name': clean(t.get('label'), 40), 'vcpu': int(vcpu),
                    'mem_gb': mem / 1024, 'disk_gb': (num(t.get('disk'), 0) or 0) / 1024, 'month': month})
    return out


def plans_vultr(data, region=''):
    out = []
    for p in (data.get('plans') if isinstance(data, dict) else None) or []:
        if not isinstance(p, dict):
            continue
        month, vcpu, mem = num(p.get('monthly_cost')), num(p.get('vcpu_count')), num(p.get('ram'))
        locs = p.get('locations') if isinstance(p.get('locations'), list) else []
        if not month or not vcpu or not mem or (region and region not in locs) or p.get('gpu_vram_gb'):
            continue
        out.append({'id': clean(p.get('id'), 40), 'name': clean(p.get('id'), 40), 'vcpu': int(vcpu), 'mem_gb': mem / 1024,
                    'disk_gb': num(p.get('disk'), 0) or 0, 'month': month})
    return out


def plans_digitalocean(data, region=''):
    out = []
    for s in (data.get('sizes') if isinstance(data, dict) else None) or []:
        if not isinstance(s, dict) or s.get('available') is False:
            continue
        month, vcpu, mem = num(s.get('price_monthly')), num(s.get('vcpus')), num(s.get('memory'))
        regions = s.get('regions') if isinstance(s.get('regions'), list) else []
        if not month or not vcpu or not mem or (region and region not in regions):
            continue
        out.append({'id': clean(s.get('slug'), 40), 'name': clean(s.get('slug'), 40), 'vcpu': int(vcpu),
                    'mem_gb': mem / 1024, 'disk_gb': num(s.get('disk'), 0) or 0, 'month': month})
    return out


def plans_hetzner(data, region=''):
    out = []
    for s in (data.get('server_types') if isinstance(data, dict) else None) or []:
        if not isinstance(s, dict) or s.get('deprecated') or s.get('deprecation'):
            continue
        prices = [p for p in s.get('prices') or [] if isinstance(p, dict)]
        pick = [p for p in prices if p.get('location') == region] or prices
        month = None
        for p in pick:
            m = num((p.get('price_monthly') or {}).get('gross') if isinstance(p.get('price_monthly'), dict) else None)
            if m is not None and (month is None or m < month):
                month = m
        vcpu, mem = num(s.get('cores')), num(s.get('memory'))
        if month is None or not vcpu or not mem:
            continue
        arm = ' (arm64)' if s.get('architecture') == 'arm' else ''
        out.append({'id': clean(s.get('name'), 40), 'name': clean(s.get('name'), 40) + arm, 'vcpu': int(vcpu),
                    'mem_gb': mem, 'disk_gb': num(s.get('disk'), 0) or 0, 'month': month})
    return out


def plans_ovh(data, region=''):
    """The public VPS catalog: each product's cheapest monthly price without a commitment.
    Prices are in hundred-millionths of the catalog's currency."""
    if not isinstance(data, dict):
        return []
    prods = {p.get('name'): p for p in data.get('products') or [] if isinstance(p, dict)}
    best = {}
    for p in data.get('plans') or []:
        if not isinstance(p, dict) or not str(p.get('planCode', '')).startswith('vps'):
            continue
        prod = prods.get(p.get('product')) or {}
        tech = ((prod.get('blobs') or {}).get('technical') or {}) if isinstance(prod.get('blobs'), dict) else {}
        cores = num(((tech.get('cpu') or {}) if isinstance(tech.get('cpu'), dict) else {}).get('cores'))
        mem = num(((tech.get('memory') or {}) if isinstance(tech.get('memory'), dict) else {}).get('size'))
        disks = ((tech.get('storage') or {}) if isinstance(tech.get('storage'), dict) else {}).get('disks') or []
        disk = sum(num(d.get('capacity'), 0) or 0 for d in disks if isinstance(d, dict))
        for pr in p.get('pricings') or []:
            if not isinstance(pr, dict) or 'renew' not in (pr.get('capacities') or []) or pr.get('intervalUnit') != 'month' \
                    or pr.get('interval') != 1 or pr.get('commitment') not in (0, None):
                continue
            price = num(pr.get('price'))
            if price is None or not cores or not mem:
                continue
            month = price / 1e8
            key = p.get('product')
            if key not in best or month < best[key]['month']:
                best[key] = {'id': clean(p.get('planCode'), 80), 'name': clean(p.get('invoiceName') or key, 40),
                             'vcpu': int(cores), 'mem_gb': mem, 'disk_gb': disk, 'month': month}
    return list(best.values())


def oci_rates(data):
    """{'E4': {'ocpu': [(min, max, price)], 'mem': [...]}, 'E2': {'fixed': ...}} per OCPU or GB hour."""
    out = {}
    for it in (data.get('items') if isinstance(data, dict) else None) or []:
        if not isinstance(it, dict):
            continue
        name = re.sub(r'\s+', ' ', str(it.get('displayName', ''))).strip()
        m = OCI_NAME.fullmatch(name)
        if not m:
            continue
        tiers = []
        for loc in it.get('currencyCodeLocalizations') or []:
            if isinstance(loc, dict) and loc.get('currencyCode') == 'USD':
                for p in loc.get('prices') or []:
                    if isinstance(p, dict) and p.get('model') == 'PAY_AS_YOU_GO' and num(p.get('value')) is not None:
                        tiers.append((num(p.get('rangeMin'), 0) or 0, num(p.get('rangeMax'), 1e18) or 1e18, num(p['value'])))
        if tiers:
            out.setdefault(m.group(1), {})[{'OCPU': 'ocpu', 'Memory': 'mem', None: 'ocpu'}[m.group(2)]] = sorted(tiers)
    return out


def tiered(units, tiers):
    """The monthly cost of units (an amount for the month) on a tiered price list."""
    total = 0.0
    for lo, hi, price in tiers:
        if units > lo:
            total += (min(units, hi) - lo) * price
    return total


def oci_month(rates, fam, ocpus, mem_gb):
    r = rates.get(fam) or {}
    if 'ocpu' not in r:
        return None
    return tiered(ocpus * MONTH_H, r['ocpu']) + (tiered(mem_gb * MONTH_H, r['mem']) if 'mem' in r else 0.0)


def azure_items(data):
    """Linux pay-as-you-go hourly prices, and reservations, of the asked size in the region."""
    out = {'hour': None, 'reservations': {}, 'product': ''}
    for it in (data.get('Items') if isinstance(data, dict) else None) or []:
        if not isinstance(it, dict) or it.get('currencyCode') not in (None, 'USD'):
            continue
        product, sku = str(it.get('productName', '')), str(it.get('skuName', ''))
        if 'Windows' in product or 'Spot' in sku or 'Low Priority' in sku:
            continue
        price = num(it.get('retailPrice'))
        if price is None:
            continue
        if it.get('type') == 'Consumption' and it.get('unitOfMeasure') == '1 Hour':
            if out['hour'] is None or price < out['hour']:
                out['hour'], out['product'] = price, clean(product, 60)
        elif it.get('type') == 'Reservation' and it.get('reservationTerm') in ('1 Year', '3 Years'):
            years = 1 if it['reservationTerm'] == '1 Year' else 3
            out['reservations'][it['reservationTerm']] = price / (12 * years)          # the term's price, per month
    return out


def gcp_rates(data, family, region):
    """(core price an hour, GB price an hour) for an on-demand machine family in a region."""
    core = ram = None
    fam = re.escape(family.upper())
    desc_rx = re.compile(rf'{fam}(?: AMD| Predefined)? Instance (Core|Ram) running in .*')
    for s in (data.get('skus') if isinstance(data, dict) else None) or []:
        if not isinstance(s, dict) or region not in (s.get('serviceRegions') or []):
            continue
        cat = s.get('category') or {}
        if not isinstance(cat, dict) or cat.get('usageType') != 'OnDemand':
            continue
        desc = str(s.get('description', ''))[:200]
        dm = desc_rx.fullmatch(desc)
        if not dm or 'Custom' in desc or 'Sole Tenancy' in desc:
            continue
        try:
            rate = s['pricingInfo'][0]['pricingExpression']['tieredRates'][-1]['unitPrice']
            price = (num(rate.get('units'), 0) or 0) + (num(rate.get('nanos'), 0) or 0) / 1e9
        except (KeyError, IndexError, TypeError, AttributeError):
            continue
        if dm.group(1) == 'Core':
            core = price
        else:
            ram = price
    return core, ram


# ---------------------------------------------------------------- per provider: the price of this machine
def price_azure(hg, info):
    sku, region = info.get('type', ''), info.get('region', '')
    if not AZ_SKU.fullmatch(sku) or not AZ_REGION.fullmatch(region):
        raise ValueError(f'the size or region from the metadata service is not one Azure names ({clean(sku)}, {clean(region)})')
    f = f"serviceName eq 'Virtual Machines' and armRegionName eq '{region}' and armSkuName eq '{sku}'"
    data = get(hg, 'azure', '/api/retail/prices?$filter=' + urllib.parse.quote(f))
    it = azure_items(data)
    if it['hour'] is None:
        raise ValueError(f'{sku} has no Linux price in {region}')
    return {'kind': 'hourly', 'hour': it['hour'], 'name': sku, 'reservations': it['reservations'],
            'published': time.strftime('%Y-%m-%d'), 'currency': 'USD'}


def price_oci(hg, info):
    shape = info.get('type', '')
    published = ''
    if shape in OCI_FREE:                                  # Always Free: no charge
        return {'kind': 'monthly', 'month': 0.0, 'name': f'{shape} (Always Free)', 'published': published, 'currency': 'USD'}
    m = OCI_SHAPE.fullmatch(shape)
    if not m:
        raise ValueError(f'the shape {clean(shape)} is not one the price list names')
    fam0 = m.group(1) or 'X9'
    data = get(hg, 'oci', '/pls/apex/cetools/api/v1/products/?currencyCode=USD')
    rates = oci_rates(data)
    cpus, mem = local_size(hg)
    arm = fam0.startswith('A')
    ocpus = num(info.get('ocpus')) or (float(cpus) if arm else max(1.0, cpus / 2))   # an x86 OCPU is two vCPUs
    mem_gb = num(info.get('memory_gb')) or round(mem)
    month = oci_month(rates, fam0, ocpus, mem_gb)
    if month is None:
        raise ValueError(f'no price for the {fam0} family')
    alt = []
    for fam in sorted(rates):
        mm = oci_month(rates, fam, float(cpus) if fam.startswith('A') else ocpus, mem_gb)
        if mm is not None and fam != fam0 and 'mem' in rates[fam]:
            sname = 'VM.Standard3.Flex' if fam == 'X9' else f'VM.Standard.{fam}.Flex'
            label = sname + (' (Ampere, arm64)' if fam.startswith('A') else '')
            alt.append({'id': sname, 'name': label, 'vcpu': cpus, 'mem_gb': mem_gb, 'disk_gb': 0, 'month': mm})
    return {'kind': 'monthly', 'month': month, 'name': f'{shape} ({ocpus:g} OCPU, {mem_gb:g} GB)', 'alternatives': alt,
            'published': clean(str(data.get('lastUpdated', ''))[:10], 10) if isinstance(data, dict) else '', 'currency': 'USD'}


def price_gcp(hg, info):
    key = secret(hg, 'gcp')
    if not key:
        raise MissingKey('GCP_BILLING_KEY')
    mtype, zone = info.get('type', ''), info.get('region', '')
    region = zone.rsplit('-', 1)[0] if zone.count('-') >= 2 else zone
    m = GCP_TYPE.fullmatch(mtype)
    if not m or not GCP_REGION.fullmatch(region):
        raise ValueError(f'the machine type or zone is not one the price list names ({clean(mtype)}, {clean(zone)})')
    cpus, mem = local_size(hg)
    if m.group(3):                                        # a custom type: n2-custom-4-8192 (vCPUs, MB)
        vcpu, ram = float(m.group(2)), float(m.group(3)) / 1024
    else:
        vcpu, ram = GCP_SHARED.get(mtype, (float(m.group(2) or cpus), float(round(mem))))
    core = gb = None
    token = ''
    for _ in range(GCP_PAGES):                            # the catalog is paged; each page is read and dropped
        q = '?pageSize=5000' + (f'&pageToken={urllib.parse.quote(token)}' if token else '')
        page = get(hg, 'gcp', f'/v1/services/{GCP_COMPUTE}/skus{q}', headers={'X-goog-api-key': key}, keep_root=True)
        c, r = gcp_rates(page, m.group(1), region)
        core, gb = core if c is None else c, gb if r is None else r
        token = str(page.get('nextPageToken') or '') if isinstance(page, dict) else ''
        del page
        if (core is not None and gb is not None) or not token or not re.fullmatch(r'[A-Za-z0-9_=-]{1,400}', token):
            break
    if core is None or gb is None:
        raise ValueError(f'no on-demand {m.group(1).upper()} price in {region}')
    return {'kind': 'hourly', 'hour': vcpu * core + ram * gb, 'name': f'{mtype} ({vcpu:g} vCPU, {ram:g} GB)',
            'published': time.strftime('%Y-%m-%d'), 'currency': 'USD'}


def price_plans(hg, provider, info):
    """The VPS providers: the plan list, and this machine's plan in it (INSTANCE_TYPE names it
    exactly; otherwise the cheapest plan of this machine's vCPUs and memory)."""
    region = re.sub(r'[^a-z0-9-]', '', (hg.C.get('PROVIDER_REGION') or '').lower())[:20]
    cur = 'EUR' if provider == 'hetzner' else 'USD'
    if provider == 'linode':
        plans = plans_linode(get(hg, 'linode', '/v4/linode/types?page_size=500'), region)
    elif provider == 'vultr':
        plans = plans_vultr(get(hg, 'vultr', '/v2/plans?per_page=500'), region)
    elif provider == 'ovh':
        sub = re.sub(r'[^A-Z]', '', (hg.C.get('OVH_SUBSIDIARY') or 'IE').upper())[:2] or 'IE'
        data = get(hg, 'ovh', f'/1.0/order/catalog/public/vps?ovhSubsidiary={sub}')
        plans = plans_ovh(data)
        found = (data.get('locale') or {}).get('currencyCode') if isinstance(data, dict) else ''
        cur = found if isinstance(found, str) and CURRENCY.fullmatch(found) else 'EUR'
    elif provider in ('digitalocean', 'hetzner'):
        key = secret(hg, provider)
        if not key:
            raise MissingKey(KEYS[provider])
        if provider == 'digitalocean':
            plans = plans_digitalocean(get(hg, provider, '/v2/sizes?per_page=200', headers={'Authorization': f'Bearer {key}'}), region)
        else:
            plans = plans_hetzner(get(hg, provider, '/v1/server_types?per_page=50', headers={'Authorization': f'Bearer {key}'}), region)
    else:
        raise ValueError('no official plan list')
    if not plans:
        raise ValueError('the plan list was empty')
    return {'kind': 'plans', 'plans': plans, 'region': region, 'published': time.strftime('%Y-%m-%d'), 'currency': cur}


def pick_plan(plans, want, cpus, mem):
    if want:
        exact = [p for p in plans if p['id'] == want or p['name'] == want]
        if exact:
            return exact[0], 'the plan named in INSTANCE_TYPE'
    same = sorted((p for p in plans if p['vcpu'] == cpus and fits(p['mem_gb'], mem)), key=lambda p: p['month'])
    if same:
        return same[0], f'matched by size ({cpus} vCPU, {mem:.1f} GB seen); INSTANCE_TYPE names the plan exactly'
    return None, ''


FETCH = {'azure': price_azure, 'oci': price_oci, 'gcp': price_gcp}
PLAN_PROVIDERS = ('linode', 'vultr', 'ovh', 'digitalocean', 'hetzner')


def official(hg, provider, info):
    """The provider's price data, from the daily cache or its official source; on failure the
    last known data with a note. Returns (data, note)."""
    cache = hg.load('pricing.json')
    cpus, mem = local_size(hg)
    key = '|'.join(str(x) for x in (provider, info.get('type', ''), info.get('region', ''), info.get('ocpus', ''),
                                     info.get('memory_gb', ''), hg.C.get('PROVIDER_REGION', ''), hg.C.get('OVH_SUBSIDIARY', ''),
                                     cpus, round(mem)))
    hit = cache.get(key)
    if hit and time.time() - hit.get('at', 0) < CACHE_S:
        return hit['data'], ''
    try:
        data = FETCH[provider](hg, info) if provider in FETCH else price_plans(hg, provider, info)
    except MissingKey as e:                               # a key the provider's API needs is not set
        return None, f'needs {e.args[0]} in {hg.C["ENV_FILE"]}'
    except Exception as e:
        if hit:
            return hit['data'], (f'last known price, of {time.strftime("%Y-%m-%d", time.localtime(hit["at"]))}: '
                                 f'the {SOURCES[provider][1]} could not be read today ({clean(e, 100)})')
        return None, f'the {SOURCES[provider][1]} could not be read ({clean(e, 100)})'
    cache = {k: v for k, v in cache.items() if time.time() - v.get('at', 0) < 30 * 86400}
    cache[key] = {'at': time.time(), 'data': data}
    hg.save(cache, 'pricing.json')
    return data, ''


def entered(hg):
    """(provider, monthly price, currency, when) an admin entered, or None."""
    month = num(hg.C.get('PRICE_MONTH'))
    if month is None:
        legacy = num(hg.C.get('PRICE_HOUR'))                # before 0.7.1: an hourly price
        if legacy is None:
            return None
        month = legacy * MONTH_H
    prov = hg.C.get('PRICE_PROVIDER') or ''
    cur = hg.C.get('PRICE_CURRENCY') or 'USD'
    return (prov if PROVIDER_TEXT.fullmatch(prov) else 'your provider', month,
            cur if CURRENCY.fullmatch(cur) else 'USD', hg.C.get('PRICE_SET') or '')


def money(hg, amount, currency='USD'):
    sym = {'USD': '$', 'EUR': 'EUR ', 'GBP': 'GBP ', 'INR': 'Rs '}.get(currency, currency + ' ')
    text = f'{sym}{amount:,.2f}'
    if currency == 'USD' and hg.C.get('USD_INR'):
        text += f' (Rs {amount * float(hg.C["USD_INR"]):,.0f})'
    return text


def ideas_from_plans(hg, plans, current, use, cur):
    """Savings from the same provider's own plans: a cheaper plan of at least this size, and
    with low use one that still leaves room (memory at least 1.5 times the peak)."""
    out = []
    if not current:
        return out
    same = sorted((p for p in plans if p['vcpu'] >= current['vcpu'] and p['mem_gb'] >= current['mem_gb'] * 0.98
                   and p['month'] < current['month'] - 0.01 and p['id'] != current['id']), key=lambda p: p['month'])
    if same:
        p = same[0]
        out.append(f'{p["name"]} ({p["vcpu"]} vCPU, {p["mem_gb"]:g} GB): {money(hg, p["month"], cur)} a month, at least as '
                   f'big, against {money(hg, current["month"], cur)}')
    peak_gb = (use.get('mem_peak') or 0) / 100 * (use.get('mem_total_mb') or 0) / 1024
    if use.get('cpu_peak') is not None and use['cpu_peak'] < 40 and peak_gb and peak_gb < current['mem_gb'] / 2:
        small = sorted((p for p in plans if p['mem_gb'] >= peak_gb * 1.5 and p['month'] < current['month'] - 0.01
                        and p['id'] != current['id']), key=lambda p: p['month'])
        if small:
            p = small[0]
            out.append(f'Smaller: peak CPU {use["cpu_peak"]}%, peak memory {peak_gb:.1f} GB of {current["mem_gb"]:g}; '
                       f'{p["name"]} ({p["vcpu"]} vCPU, {p["mem_gb"]:g} GB) is {money(hg, p["month"], cur)} a month')
    return out


def estimate(hg):
    """The cost estimate for a server that is not on AWS, in the shape cost_estimate() returns."""
    info = dict(hg.cloud_info())
    provider = info.get('cloud', 'other')
    use = hg.usage_stats() or {}
    cpus, mem = local_size(hg)
    disk = hg.ebs_gb()
    base = {'instance_type': hg.C['INSTANCE_TYPE'] or info.get('type') or 'unknown', 'region': info.get('region') or '',
            'spec': {}, 'live_prices': False, 'priced': False, 'published': None, 'month': 0.0, 'day': 0.0, 'lines': {},
            'per_service': [], 'use': use, 'disk_gb': disk, 'public_ipv4': False, 'ideas': [], 'rates': {'hour': None},
            'provider': hg.CLOUD_NAMES.get(provider, provider), 'currency': 'USD', 'note': '', 'heading': ''}
    mine = entered(hg) if num(hg.C.get('PRICE_MONTH')) is not None else None    # an admin's price overrides a list
    data, note = (official(hg, provider, info) if provider in SOURCES and not mine else (None, ''))
    stale = note.startswith('last known')
    base['region'] = clean(base['region'], 40)
    lines, ideas, cur = {}, [], 'USD'
    if data:
        cur = data.get('currency') or 'USD'
        src = SOURCES[provider][1]
        if data['kind'] == 'plans':
            plan, how = pick_plan(data['plans'], hg.C['INSTANCE_TYPE'], cpus, mem)
            if plan:
                lines['plan (disk and transfer included)'] = plan['month']
                base.update(instance_type=plan['name'], spec={'vcpu': plan['vcpu'], 'mem_gb': plan['mem_gb']},
                            rates={'hour': plan['month'] / MONTH_H})
                base['region'] = data.get('region') or base['region']
                note = '; '.join(x for x in (how, note) if x)
                ideas = ideas_from_plans(hg, data['plans'], plan, use, cur)
            else:
                data, note = None, (f'no plan in the {src} has this machine\'s {cpus} vCPU and {mem:.1f} GB; '
                                    'name it with INSTANCE_TYPE')
        else:
            month = data['month'] if data['kind'] == 'monthly' else data['hour'] * MONTH_H
            lines['instance (compute only)'] = month
            base.update(instance_type=data['name'], rates={'hour': month / MONTH_H})
            for term, per_month in sorted((data.get('reservations') or {}).items()):
                if per_month < month:
                    ideas.append(f'A {term.lower()} reservation of {data["name"]}: {money(hg, per_month, cur)} a month instead '
                                 f'of {money(hg, month, cur)} ({SOURCES[provider][0]}\'s own reservation price)')
            alts = data.get('alternatives') or []
            cheaper = sorted((a for a in alts if a['month'] < month - 0.01), key=lambda a: a['month'])
            if cheaper:
                a = cheaper[0]
                ideas.append(f'{a["name"]} with the same OCPUs and memory: {money(hg, a["month"], cur)} a month'
                             + ('; first check that every image in the stack runs on arm64' if 'arm64' in a['name'] else ''))
            ideas.append('Disk, traffic and public addresses are not in this figure: see '
                         f'{SOURCES[provider][0]}\'s own price pages for them')
        if data:
            base.update(priced=True, live_prices=not stale, published=data.get('published'))
            base['heading'] = (f'estimate, {SOURCES[provider][0]}, {src} ({SOURCES[provider][2]}), '
                               f'prices of {data.get("published") or "today"}'
                               + (f', {base["region"]}' if base['region'] else ''))
    if not base['priced']:
        mine = mine or entered(hg)
        if mine:
            prov, month, cur, when = mine
            lines = {'plan (the price you entered)': month}
            base.update(priced=True, rates={'hour': month / MONTH_H}, provider=prov,
                        heading=f'price you entered for {prov}' + (f' on {when}' if when else ''))
            ideas = ['Compare with your provider\'s current plans: host-guard reads no price list for it']
    month = sum(lines.values())
    use_svc = use.get('svc') or {}
    cpu_sum = sum(c for c, _ in use_svc.values()) or 1
    mem_sum = sum(m for _, m in use_svc.values()) or 1
    share = {k: 0.5 * c / cpu_sum + 0.5 * m / mem_sum for k, (c, m) in use_svc.items()}
    per_service = sorted(((k, round(month * v, 2)) for k, v in share.items()), key=lambda x: -x[1])
    base.update(month=round(month, 2), day=round(month / 30.4, 2), lines={k: round(v, 2) for k, v in lines.items()},
                per_service=per_service, ideas=ideas, currency=cur, note=note)
    return base


# ---------------------------------------------------------------- hostguard setup
def priceable(hg):
    """Can the cost report price this server without an admin entering a price?"""
    provider = hg.cloud_info().get('cloud', 'other')
    if provider == 'aws' or entered(hg):
        return True
    return provider in SOURCES and (provider not in KEYS or bool(secret(hg, provider)))


def setup(hg, args):
    """`hostguard setup [--provider NAME] [--monthly PRICE] [--currency USD]`: the provider and
    monthly price for the cost report where no official price list can be read. Asks when run
    in a terminal without them."""
    if args[:1] == ['--check']:
        return 0 if priceable(hg) else 3
    opts = {}
    it = iter(args)
    for a in it:
        if a in ('--provider', '--monthly', '--currency'):
            opts[a[2:]] = next(it, '')
        else:
            print(f'unknown option {clean(a, 40)}')
            return 2
    info = hg.cloud_info()
    provider = info.get('cloud', 'other')
    if provider in SOURCES and not opts:
        print(f'This server runs on {hg.CLOUD_NAMES.get(provider, provider)}: its price comes from the '
              f'{SOURCES[provider][1]}' + (f' (set {KEYS[provider]} in {hg.C["ENV_FILE"]})' if provider in KEYS else '')
              + '. An entered price overrides it: hostguard setup --provider NAME --monthly PRICE')
        return 0
    if provider == 'aws':
        print('This server runs on AWS: its price comes from AWS\'s public price files; an entered price is not used there.')
        return 0 if not opts else 2
    if 'monthly' not in opts and sys.stdin.isatty():
        default = hg.CLOUD_NAMES.get(provider, '') if provider not in ('other',) else ''
        opts['provider'] = input(f'Hosting provider{f" [{default}]" if default else ""}: ').strip() or default
        opts['monthly'] = input('What the server costs a month (a number): ').strip()
        opts['currency'] = input('Currency [USD]: ').strip().upper() or 'USD'
    prov, cur = (opts.get('provider') or '').strip(), (opts.get('currency') or 'USD').strip().upper()
    month = num(opts.get('monthly'))
    if month is None or not PROVIDER_TEXT.fullmatch(prov or 'x') or not CURRENCY.fullmatch(cur):
        print('Give a provider name (letters, digits, spaces, up to 40), a monthly price (a number) and a '
              'three-letter currency, for example: hostguard setup --provider "Example VPS" --monthly 12.50 --currency EUR')
        return 2
    hg.set_conf('PRICE_PROVIDER', prov or 'your provider')
    hg.set_conf('PRICE_MONTH', f'{month:g}')
    hg.set_conf('PRICE_CURRENCY', cur)
    hg.set_conf('PRICE_SET', time.strftime('%Y-%m-%d'))
    print(f'Saved: {prov or "your provider"}, {money(hg, month, cur)} a month. The daily report shows it as the price you entered.')
    return 0
