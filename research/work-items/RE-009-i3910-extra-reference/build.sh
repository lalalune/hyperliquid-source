#!/usr/bin/env bash
# Run from the repository root, with a new scratch directory. No probe is run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0 RUSTUP_AUTO_INSTALL=0 CARGO_TARGET_DIR="$d/target"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
rustc -Vv
cargo -V
python3 -B "$p/stage.py" "$d/layout"
cd "$d/layout"
mkdir -p "$d/objects/expecting"
rustc --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csave-temps --out-dir "$d/objects/expecting" expecting.rs

compile_probe() {
    local label=$1 unit=$2 bin=$3
    shift 3
    local dst="$d/objects/$label" stem="${bin//-/_}" deps="$d/target/release/deps"
    mkdir "$dst"
    # Cargo may reuse a stem when the source layout changes. Never mix old .o files.
    rm -f "$deps/$stem"-*.rcgu.o
    cargo rustc -j1 --offline --locked --release --manifest-path "research/work-items/$unit/Cargo.toml" \
        --bin "$bin" -- -Csave-temps "$@" >"$d/$label.log" 2>&1 || { tail -40 "$d/$label.log"; exit 1; }
    tail -1 "$d/$label.log"
    cp "$deps/$stem"-*.rcgu.o "$dst/"
    printf '%s objects: ' "$label"
    find "$dst" -name '*.o' | wc -l
}

compile_probe guards RE-009-node115-db-shard-guards storage-guards
compile_probe display RE-009-node115-checkpoint-home-display checkpoint-display
compile_probe tracker RE-009-i3910-a-tracker-name tracker-name
# Bindings only. Retain rustc's post-ThinLTO ELF objects and omit native linking.
compile_probe archive RE-009-node115-archive-index archive-index -Clinker=true -Ccodegen-units=1
compile_probe original original current-evm-snapshot -Clinker=true
compile_probe joined RE-009-node115-current-evm-snapshot current-evm-snapshot -Clinker=true
