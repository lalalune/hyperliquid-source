#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
python3 "$packet/verify.py"
rustc +1.95.0 --version
build=$(mktemp -d "$PWD/work/fees015.XXXXXX")
manifest=src/node115-fees/indexed-credit/Cargo.toml
export CARGO_TARGET_DIR="$build" CARGO_BUILD_JOBS=2
cargo +1.95.0 build --offline --locked --release --manifest-path "$manifest"
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes "$packet/probe.rs" \
  -L "dependency=$build/release/deps" \
  --extern "node115_indexed_fee_credit=$build/release/libnode115_indexed_fee_credit.rlib" \
  -o "$build/probe"
"$build/probe"
