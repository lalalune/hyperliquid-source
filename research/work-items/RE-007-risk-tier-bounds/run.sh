#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
readelf --version | head -1
python3 -V
for mode in default compact; do
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --cfg "$mode" "$p/range.rs" --test -o "work/tier-bounds-$mode"
    "work/tier-bounds-$mode" --test-threads=1
done
python3 -B "$p/replay.py" "$@"
