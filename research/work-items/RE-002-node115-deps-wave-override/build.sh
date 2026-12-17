#!/bin/bash
set -euo pipefail
p=research/work-items/RE-002-node115-deps-wave-override
export CARGO_TARGET_DIR="$PWD/work/target-deps/override"
rustc +1.95.0 -Vv
cargo +1.95.0 test --offline --locked --release --manifest-path "$p/Cargo.toml"
for id in a b; do
    out=$(mktemp -d "$CARGO_TARGET_DIR/objects-$id.XXXXXX")
    rustc +1.95.0 --edition=2024 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie \
        -C lto=thin -C codegen-units=16 -C save-temps -C link-arg=-Wl,--emit-relocs \
        --crate-name connector_probe "$p/main.rs" --out-dir "$out"
    python3 -B "$p/replay.py" --built "$out"
done
