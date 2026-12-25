#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Two isolated Cargo builds of the Rust probe. Only generated fixtures run.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
mkdir -p "${1:?pass a scratch directory}"
out=$(realpath "$1")
rustc +1.95.0 -vV
cargo +1.95.0 --version
for pass in a b; do
    export CARGO_TARGET_DIR="$out/$pass"
    mkdir "$CARGO_TARGET_DIR"
    export CARGO_HOME="$CARGO_TARGET_DIR/home"
    args=(--release --offline --locked -j1 --manifest-path "$packet/Cargo.toml")
    echo "Fresh build $pass"
    cargo +1.95.0 build "${args[@]}"
    sha256sum "$CARGO_TARGET_DIR/release/libnode115_multi_array.a" | cut -d' ' -f1
done
cargo +1.95.0 test "${args[@]}" --lib -- --test-threads=1
