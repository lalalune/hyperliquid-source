#!/bin/bash
set -euo pipefail
d=research/work-items/RE-010-node115-i3914-a
w=work/i3914-a
mkdir -p "$w"
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/$w"
cargo +1.95.0 build --offline --locked --release --manifest-path src/node115-slice20-equal/Cargo.toml
rustc +1.95.0 --edition=2024 -O "$d/probe.rs" --extern node115_slice20_equal="$w/release/libnode115_slice20_equal.rlib" -o "$w/probe"
python3 -B "$d/compare.py" | tee "$w/offline.log"
if test -f "$d/MANIFEST.sha256"; then
  cmp "$w/offline.log" "$d/offline.log"
  (cd "$d" && sha256sum -c MANIFEST.sha256)
fi
