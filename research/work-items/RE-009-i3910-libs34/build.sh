#!/usr/bin/env bash
# MIT. Build both probes offline. Neither executable is run.
set -eu
items=research/work-items
packet="$items/RE-009-i3910-libs34"
scratch=${1:?supply an empty private scratch directory}
mkdir -p "$scratch"
scratch=$(cd "$scratch" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
unset RUSTFLAGS
rustc +1.95.0 -vV
cargo +1.95.0 -V
cp -R "$items/RE-011-node115-evm-block-node-176cc20/harness" "$scratch/model"
cp "$items/RE-011-evm-tx-collect-1768fe0/transactions.rs" "$scratch/model/rethp/src/lib.rs"
cp "$items/RE-011-evm-archive-row-drop-230e6e0/roots.rs" "$scratch/model/src/main.rs"
cargo +1.95.0 rustc --offline --release --locked --manifest-path "$scratch/model/Cargo.toml" \
    -j1 --target-dir "$scratch/rows" -- -Csave-temps -Ccodegen-units=8 \
    -Cllvm-args=-inline-cold-callsite-threshold=80
RUSTFLAGS="-Csave-temps" cargo +1.95.0 build --offline -j1 --release --locked \
    --manifest-path "$packet/harness/Cargo.toml" --target-dir "$scratch/lib"
python3 -B "$packet/capture.py" "$scratch" > "$scratch/compiler.json"
cmp "$packet/compiler.json" "$scratch/compiler.json"
