#!/usr/bin/env bash
set -eu
deps=work/v28/c32/x86_64-unknown-linux-gnu/release/deps
for out in work/v28/{f1,f2}; do
    mkdir -p "$out"
    rustc +1.95.0 -C codegen-units=2 -C opt-level=3 -C overflow-checks=yes \
      -C lto=thin -C save-temps --edition=2021 --target x86_64-unknown-linux-gnu \
      -L dependency=work/v28/c32/release/deps -L dependency="$deps" \
      --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --out-dir "$out" "$(dirname "$0")/fields.rs"
done
