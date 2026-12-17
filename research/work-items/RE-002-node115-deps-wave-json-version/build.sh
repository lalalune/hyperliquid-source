#!/bin/bash
set -eu
packet=research/work-items/RE-002-node115-deps-wave-json-version
export CARGO_NET_OFFLINE=true
rustc +1.95.0 -Vv
cargo +1.95.0 -V
for v in 142 151 154; do
    export CARGO_TARGET_DIR="$PWD/work/target-deps/reader-$v"
    for cmd in build test; do
        cargo +1.95.0 "$cmd" --release --offline --locked --manifest-path "$packet/v$v/Cargo.toml"
    done
done
python3 "$packet/compare.py" --built
export CARGO_TARGET_DIR="$PWD/work/target-deps/reader-refs-151"
RUSTFLAGS='-C link-arg=-Wl,--emit-relocs' cargo +1.95.0 build --release --offline --locked --manifest-path "$packet/v151/Cargo.toml"
python3 "$packet/escape.py" --built
