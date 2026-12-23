#!/bin/bash
set -eu
d=research/work-items/RE-004-node115-i3913-a
mkdir -p work
rustc +1.95.0 --edition=2021 "$d/entry.rs" -o work/i3913-entry
python3 -B "$d/replay.py" >work/i3913.log
diff -u "$d/offline.log" work/i3913.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
