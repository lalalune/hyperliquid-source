#!/usr/bin/env bash
# Build only. None of the linked images are run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
d=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RUSTFLAGS="-C save-temps"
export CARGO_TARGET_DIR="$d/target" RAYON_NUM_THREADS=1 CARGO_INCREMENTAL=0
rustc +1.95.0 -vV
cargo +1.95.0 -V
for mode in baseline input pair; do
    python3 -B "$p/prepare.py" "$d" "$mode"
    nice -n19 cargo +1.95.0 rustc --offline --locked --release \
        --manifest-path "$d/subject/harness/Cargo.toml" \
        --config profile.release.package.uses.codegen-units=16 \
        --bin evm_wire_tx_signed -- -Cllvm-args=-import-instr-limit=100 -A warnings
    binary="$d/target/release/evm_wire_tx_signed"
    tag=$(find "$d/target/release/deps" -samefile "$binary" -type f)
    test -f "$tag"
    mkdir -p "$d/$mode"
    cp "$binary" "$d/$mode/probe"
    cp "$tag".uses-*.rcgu.o "$d/$mode/"
done
python3 -B "$p/capture.py" "$d" > "$d/build.json"
cmp "$d/build.json" "$p/build.json"
