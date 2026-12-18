#!/bin/bash
set -euo pipefail
out=${1:?new work directory}
deps=${2:?new dependency directory}
p=$(dirname "$0")
test ! -e "$out" && test ! -e "$deps" || exit 2
manifest=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$p/input.rs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 \
    --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release \
    --manifest-path "$manifest" --bin alt-action-harness
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
mkdir "$out/input"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps"
    -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=16)
for name in serde const_hex alt_u256 bytes chrono rmp_serde tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    cfg+=(--extern "$name=${libs[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib --out-dir "$out" "$out/src/lib.rs"
rustc +1.95.0 "${cfg[@]}" --out-dir "$out/input" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" \
    -Clto=thin -Csave-temps -Cllvm-args=-threads=4 "$p/input.rs"
