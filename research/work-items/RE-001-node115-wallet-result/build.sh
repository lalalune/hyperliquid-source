#!/usr/bin/env bash
set -euo pipefail
[[ $1 == work/* && ! -e $1 ]]
export CARGO_TARGET_DIR="$PWD/$1/base"
cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml -j2 --release --offline --locked
rustc +1.95.0 --edition=2024 --crate-name wallet_fields --crate-type=lib \
    -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 \
    --extern "node115_base=$CARGO_TARGET_DIR/release/libnode115_base.rlib" \
    -L "dependency=$CARGO_TARGET_DIR/release/deps" --emit=obj -o "$1/fields.o" "$(dirname "$0")/roots.rs"
