#!/bin/sh
set -eu
p=research/work-items/RE-009-node115-i11359-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work/i11359-a
python3 -B "$p/replay.py" > work/i11359-a/replay.log
diff -u "$p/offline.log" work/i11359-a/replay.log
tail -1 work/i11359-a/replay.log
