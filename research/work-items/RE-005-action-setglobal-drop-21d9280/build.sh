#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}"
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs"
RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=." cargo +1.95.0 build --manifest-path "$manifest" \
    -p tikv-jemallocator -p node115-alt-trading-action-serialize --jobs 4 \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
deps="$CARGO_TARGET_DIR/$target/release/deps"
args=()
for name in node115_alt_trading_action_serialize tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}"
    args+=(--extern "$name=${libs[0]}")
done
rustc +1.95.0 --remap-path-prefix="$PWD=." --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
    --target "$target" -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
    -Clto=thin -Csave-temps --crate-name global_cleanup "${args[@]}" --out-dir "$out" \
    "$d/driver.rs" -Ccodegen-units=16 -Cllvm-args=-threads=4
nm -SC --radix=d "$out/global_cleanup" | grep -E 'drop_in_place<.*(GlobalPrices|SetGlobalAction)>$'
