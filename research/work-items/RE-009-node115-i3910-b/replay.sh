#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-node115-i3910-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
out=$(mktemp -d work/i3910-b.XXXXXX)
rustc +1.95.0 --edition=2021 -Dwarnings "$p/route.rs" -o "$out/model"
python3 -B "$p/check.py" "$out/model" >"$out/offline.log"
diff -u "$p/offline.log" "$out/offline.log"
cat "$out/offline.log"
