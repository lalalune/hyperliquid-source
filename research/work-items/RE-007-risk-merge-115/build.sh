#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
p=$(dirname "$0")
d=$(realpath "$1")
export QTY_DIR="$d/l1/src/qtys"
mkdir -p "$QTY_DIR"
# Only the source coordinates are specified. #[track_caller] emits each
# location and the path pointer relocation alongside the arithmetic.
{
    printf '\n%.0s' {1..25}
    echo 'sum!(value_sum, u64, u64::saturating_add);'
} >"$QTY_DIR/impl_ntl.rs"
{
    printf '\n%.0s' {1..8}
    echo 'sum!(gross_sum, u64, u64::saturating_add);'
} >"$QTY_DIR/impl_sz.rs"
{
    printf '\n%.0s' {1..831}
    echo 'sum!(net_sum, i64, clamp_signed);'
    echo
    echo 'sum!(adjust_sum, i64, clamp_signed);'
} >"$QTY_DIR/mod.rs"

cargo +1.95.0 build --release --locked --offline -j 1 \
    --manifest-path src/node115-overflow-event/Cargo.toml --target-dir "$d/target"
rel="$d/target/release"
args=(+1.95.0 --edition=2024 --crate-name positions -O -Coverflow-checks=yes
      -Ccodegen-units=1 --remap-path-prefix="$QTY_DIR=l1/src/qtys"
      -L dependency="$rel/deps" --extern node115_overflow_event="$rel/libnode115_overflow_event.rlib")
rustc "${args[@]}" --crate-type lib --emit=obj --cfg narrow "$p/merge.rs" -o "$d/narrow.o"
for build in a b; do
    rustc "${args[@]}" --crate-type lib --emit=obj "$p/merge.rs" -o "$d/$build.o"
done
rustc "${args[@]}" "$p/merge.rs" --test -o "$d/tests"
"$d/tests" --test-threads=1
