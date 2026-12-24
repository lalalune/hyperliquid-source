#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
export CARGO_TARGET_DIR="$PWD/work/610" CARGO_BUILD_JOBS=2
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings"
rustc +1.95.0 -V
cargo +1.95.0 build --quiet --release --offline --locked --bin recon \
    --manifest-path src/node115-info-vault-summaries-select/Cargo.toml
deps=work/610/release/deps
libs=("$deps"/libvault_summaries_select-*.rlib)
test "${#libs[@]}" -eq 1
rustc +1.95.0 --edition=2021 -O -C overflow-checks=on -C lto=thin -L dependency="$deps" \
    --extern vault_summaries_select="${libs[0]}" "$p/boundary.rs" -o work/610/boundary
work/610/boundary
python3 -B "$p/check.py"
