#!/usr/bin/env bash
# Compile the fixed snapshot scalar probe, retain post-ThinLTO objects.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
mkdir -p "$d"
d=$(cd "$d" && pwd)
sha256sum -c "$p/BUILD.sha256"
export CARGO_HOME="$d/cargo" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export TMPDIR="$d" RAYON_NUM_THREADS=1
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 rustc --locked --offline --release -j1 --bin snapshot-scalars \
    --manifest-path research/work-items/RE-009-i3910-a-root-scalars/Cargo.toml \
    --target-dir "$d/build" -- -C save-temps -C link-arg=-Wl,--emit-relocs
cd "$d/build/release/deps"
sha256sum snapshot_scalars-*.rcgu.o | sort -k2
du -sh "$d"
