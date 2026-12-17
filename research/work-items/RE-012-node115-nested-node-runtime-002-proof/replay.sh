#!/bin/bash
set -eu
packet=$(dirname "$0")
target=work/002build
python3 "$packet/verify.py"
rustc +1.95.0 -V
cargo +1.95.0 build --quiet --offline --locked -j2 --manifest-path src/node-runtime/wire/client/Cargo.toml --target-dir "$target"
rustc +1.95.0 --edition 2024 "$packet/probe.rs" -L dependency="$target/debug/deps" \
    --extern node115_client_block_success="$target/debug/libnode115_client_block_success.rlib" -o work/002probe
work/002probe
