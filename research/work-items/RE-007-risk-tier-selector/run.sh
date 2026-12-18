#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
rustc +1.95.0 -Vv
readelf --version | head -1
python3 -V
for mode in hinted checked; do
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --cfg "$mode" "$p/range.rs" --test -o "work/tier-selector-$mode"
    "work/tier-selector-$mode" --test-threads=1
done
python3 -B "$p/verify_selector.py" "$@"
