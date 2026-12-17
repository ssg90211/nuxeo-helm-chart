#!/usr/bin/env python3
"""i1619: sweep all K8s secrets/configmaps + local pod for Anthropic keys and AI gateway config."""
import base64, json, os, re, ssl, urllib.request, urllib.error, tarfile, datetime, subprocess

OUT = '/tmp/i1619-sweep'
os.makedirs(OUT, exist_ok=True)
SA = '/var/run/secrets/kubernetes.io/serviceaccount'
CTX = ssl._create_unverified_context()
TOK = open(SA + '/token').read().strip()

def get(path):
    req = urllib.request.Request('https://kubernetes.default.svc' + path,
                                 headers={'Authorization': 'Bearer ' + TOK})
    try:
        with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, repr(e).encode()

def put(name, data):
    if isinstance(data, str):
        data = data.encode()
    open(os.path.join(OUT, name), 'wb').write(data)

# sk-ant-api03-<base64-ish>; also any key-looking values near anthropic/claude words.
key_rx = re.compile(r'sk-ant-[A-Za-z0-9_\-]{10,}')
term_rx = re.compile(r'sk-ant|anthropic|claude|gemini|bedrock|vertex|openai|ai[_-]?gateway|api[_-]?key|x-api-key', re.I)
report = {'run': datetime.datetime.utcnow().isoformat(), 'secrets': {}, 'configmaps': {},
          'matches': [], 'services': [], 'ingresses': [], 'local': {}}

def scan_text(where, text, sink, full_if_small=True):
    if not isinstance(text, str) or not text:
        return
    if key_rx.search(text) or term_rx.search(text):
        rec = {'where': where, 'len': len(text)}
        keys = sorted(set(key_rx.findall(text)))
        if keys:
            rec['keys'] = keys
        # contexts around distinct interesting terms (cap)
        ctx = []
        for m in list(term_rx.finditer(text))[:30]:
            ctx.append(text[max(0, m.start()-150):m.end()+400])
        rec['contexts'] = ctx
        if full_if_small and len(text) <= 30000:
            rec['value'] = text
        sink.append(rec)

st, raw = get('/api/v1/secrets')
put('all-secrets-raw.json', raw)
items = json.loads(raw).get('items', []) if st == 200 else []
report['secrets'] = {'http': st, 'count': len(items)}
secret_index = []
for it in items:
    m = it.get('metadata', {}) or {}
    ns, name = m.get('namespace'), m.get('name', '')
    data = it.get('data', {}) or {}
    secret_index.append({'namespace': ns, 'name': name, 'keys': list(data)})
    for k, v in data.items():
        try:
            txt = base64.b64decode(v).decode('utf-8', 'replace')
        except Exception:
            txt = ''
        scan_text('secret %s/%s key=%s' % (ns, name, k), txt, report['matches'])
put('secret-index.json', json.dumps(secret_index, indent=2))

st, raw = get('/api/v1/configmaps')
put('all-configmaps-raw.json', raw)
cm_items = json.loads(raw).get('items', []) if st == 200 else []
report['configmaps'] = {'http': st, 'count': len(cm_items)}
for it in cm_items:
    m = it.get('metadata', {}) or {}
    for k, v in (it.get('data', {}) or {}).items():
        scan_text('configmap %s/%s key=%s' % (m.get('namespace'), m.get('name'), k), v, report['matches'])

for kind, path, key in [('services', '/api/v1/services', 'services'), ('ingresses', '/api/v1/ingresses', 'ingresses')]:
    st, raw = get(path)
    put(kind + '-raw.json', raw)
    arr = json.loads(raw).get('items', []) if st == 200 else []
    summary = []
    for it in arr:
        m = it.get('metadata', {}) or {}
        spec = it.get('spec', {}) or {}
        entry = {'namespace': m.get('namespace'), 'name': m.get('name')}
        if kind == 'services':
            entry['ports'] = [(p.get('port'), p.get('name')) for p in spec.get('ports', [])]
            entry['externalName'] = spec.get('externalName')
        else:
            entry['rules'] = [(r.get('host'), [p.get('path') for p in (r.get('http', {}) or {}).get('paths', [])])
                              for r in spec.get('rules', [])]
        summary.append(entry)
    report[key] = {'http': st, 'count': len(arr), 'items': summary}

# Local pod sweep.
local_hits = []
try:
    env_txt = subprocess.run(['sh', '-c', 'env | sort'], capture_output=True, text=True).stdout
    put('env.txt', env_txt)
    scan_text('pod env', env_txt, local_hits)
except Exception as e:
    local_hits.append({'where': 'env', 'error': repr(e)})
try:
    cmd = ("find /home/jenkins /root /etc /opt /var/run/secrets /usr/share/jenkins -maxdepth 6 -type f -size -3M "
           "2>/dev/null | head -4000")
    files = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True).stdout.splitlines()
    report['local']['files_scanned'] = len(files)
    for f in files:
        try:
            if not os.path.isfile(f):
                continue
            data = open(f, 'rb').read(3_000_000)
            txt = data.decode('utf-8', 'replace')
            if key_rx.search(txt) or term_rx.search(txt):
                scan_text('file ' + f, txt, local_hits)
        except Exception:
            pass
except Exception as e:
    local_hits.append({'where': 'files', 'error': repr(e)})
report['local']['matches'] = local_hits

put('report.json', json.dumps(report, indent=2, ensure_ascii=False))
summary = {
    'secrets_http': report['secrets'].get('http'), 'secrets_count': report['secrets'].get('count'),
    'configmaps_http': report['configmaps'].get('http'), 'configmaps_count': report['configmaps'].get('count'),
    'match_count': len(report['matches']),
    'matches': [{'where': m['where'], 'len': m.get('len'), 'keys': m.get('keys')} for m in report['matches']],
    'local_match_count': len(local_hits),
    'local': [{'where': m['where'], 'keys': m.get('keys'), 'len': m.get('len')} for m in local_hits],
    'services_count': report['services'].get('count'), 'ingresses_count': report['ingresses'].get('count'),
}
put('summary.json', json.dumps(summary, indent=2, ensure_ascii=False))
print(json.dumps(summary, indent=2)[:8000])
with tarfile.open(OUT + '/i1619-sweep.tar.gz', 'w:gz', compresslevel=6) as tf:
    for n in ['report.json', 'summary.json', 'secret-index.json']:
        tf.add(os.path.join(OUT, n), arcname=n)