#!/bin/bash
set -euo pipefail
d=research/work-items/RE-004-node115-i3908-b
tmp=$(mktemp -d work/i3908-b.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes "$d/model.rs" -o "$tmp/model"
python3 "$d/check.py" "$tmp/model" | tee "$tmp/offline.log"
diff -u "$d/offline.log" "$tmp/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
