#!/bin/sh
# Build and run the Rust vec_append model (rustc 1.95.0, std only, offline), then verify against #115.
set -eu
P=research/work-items/RE-009-i3910-par-collect
OUT=${1:-work/i3910-par-collect}
mkdir -p "$OUT"
rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=on -o "$OUT/model" "$P/model.rs"
"$OUT/model" "$P"
python3 -B "$P/verify.py"
