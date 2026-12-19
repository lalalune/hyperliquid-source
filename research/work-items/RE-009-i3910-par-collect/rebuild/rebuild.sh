#!/bin/sh
# Rebuild the rayon collector probe (rustc 1.95.0, offline, vendored crates) and compare with #115.
set -eu
R=research/work-items/RE-009-i3910-par-collect/rebuild
T=${1:-$PWD/work/i3910-par-collect/target}
CARGO_TARGET_DIR=$T cargo +1.95.0 build --release --offline --locked --manifest-path $R/Cargo.toml
python3 -B $R/compare.py $T/release/par-collect
