#!/bin/bash
set -euo pipefail
out=$1
test ! -e "$out"
mkdir -p "$out"/{joined,split}
src=$(dirname "$0")/checked.rs
export CARGO_HOME="$PWD/$out/empty"
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
cargo +1.95.0 build --release --offline --locked -j2 -p tikv-jemallocator \
    --manifest-path research/work-items/RE-005-node115-delayed-action-rmp-writers/harness/Cargo.toml \
    --target x86_64-unknown-linux-gnu --target-dir "$out/deps" \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]'
d="$out/deps/x86_64-unknown-linux-gnu/release/deps"
files=("$d"/libtikv_jemallocator-*.rlib)
test "${#files[@]}" = 1
flags=(--edition=2024 --target x86_64-unknown-linux-gnu --crate-name probe -O
       -Coverflow-checks=yes -Clto=thin -Ccodegen-units=5 -Csave-temps -Clinker=true
       -L "dependency=$d" --extern "tikv_jemallocator=${files[0]}")
"$RUSTC" "${flags[@]}" --out-dir "$out/joined" "$src"
"$RUSTC" "${flags[@]}" --cfg split --out-dir "$out/split" "$src"
for mode in joined split; do
    "$RUSTC" --edition=2024 --test -O -Coverflow-checks=yes --cfg "$mode" "$src" -o "$out/$mode/tests"
    "$out/$mode/tests" --test-threads=1
done
