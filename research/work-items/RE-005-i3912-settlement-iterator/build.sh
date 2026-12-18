#!/usr/bin/env bash
set -eu
out=$1
mkdir "$out"
flags=(--crate-type=lib --edition=2024 --emit=obj --target x86_64-unknown-linux-gnu -O -Coverflow-checks=yes -Ccodegen-units=3)
for mode in ordering equality; do
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" --out-dir "$out/$mode" "$(dirname "$0")/settlement.rs"
done
