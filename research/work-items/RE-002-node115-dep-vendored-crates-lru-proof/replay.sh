#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
w=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
mkdir -p work
tmp=$(mktemp -d work/lru.XXXXXXXX)
rustc +1.95.0 -V
cargo +1.95.0 build --quiet --locked --offline --release -j2 \
  --manifest-path "$w/harness/hb16/Cargo.toml" -p hl_w21_ihb_lib_hb16 --target-dir "$tmp"
d=$tmp/release/deps
rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes --crate-type=lib \
  --emit=obj -L dependency="$d" --extern hb="$(echo "$d"/libhl_w21_ihb_lib_hb16-*.rlib)" \
  --extern lru="$(echo "$d"/liblru-*.rlib)" "$p/layout.rs" -o "$tmp/layout.o"
python3 -B "$p/verify.py" "$tmp/layout.o" "$w"
