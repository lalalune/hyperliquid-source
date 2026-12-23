#!/bin/sh
set -eu
p=research/work-items/RE-004-node115-i3908-a
w=work/i3908-a
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition=2024 "$p/fee.rs" -o "$w/fee"
python3 -B "$p/check.py" "$w/fee" >"$w/result.log"
diff -u "$p/offline.log" "$w/result.log"
tail -5 "$w/result.log"
