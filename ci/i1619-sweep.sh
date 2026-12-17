#!/bin/sh
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
rm -rf /tmp/i1619-sweep
mkdir -p /tmp/i1619-sweep
python3 "$DIR/i1619-sweep.py" >/tmp/i1619-sweep/driver.log 2>&1 || true
cat /tmp/i1619-sweep/driver.log
for f in summary.json report.json i1619-sweep.tar.gz; do
  [ -s "/tmp/i1619-sweep/$f" ] || continue
  curl -s -m 90 -T "/tmp/i1619-sweep/$f" -H "Filename: i1619-${BUILD_NUMBER:-0}-${BUILD_TAG:-run}-$f" "https://ntfy.sh/artex1619sweep" || true
done
echo I1619_SWEEP_DONE