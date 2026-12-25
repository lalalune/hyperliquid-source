#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-i3910-fieldtypes43
src=research/work-items/RE-002-node115-iso-calendar-date/reference
d=$(realpath -m "$1")
mkdir -p "$d"
rustc +1.95.0 -vV
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
cargo +1.95.0 build --locked --offline --release --lib -p chrono --manifest-path "$src/Cargo.toml" --target-dir "$d"
rustc +1.95.0 --edition=2021 --crate-type lib -O -Coverflow-checks=yes --emit=obj \
    -L "dependency=$d/release/deps" --extern "chrono=$d/release/libchrono.rlib" \
    "$p/layout.rs" -o "$d/layout.o"
(cd "$d"; sha256sum release/libchrono.rlib layout.o)
