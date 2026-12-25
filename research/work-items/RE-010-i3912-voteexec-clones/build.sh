#!/bin/sh
# Run from repository root. Build only our synthetic fixture. Never run the node.
set -eu
packet=research/work-items/RE-010-i3912-voteexec-clones
out=${1:?pass an empty output directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
test -z "$(ls -A "$out")"
commit=59807616e1fa2540724bfbac14d7976d7e4a3860
test "$(rustc -vV | sed -n 's/^commit-hash: //p')" = "$commit"
test "$(rustc -vV | sed -n 's/^host: //p')" = x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0
map="--remap-path-prefix=$(rustc --print sysroot)/lib/rustlib/src/rust=/rustc/$commit"
export RUSTFLAGS="-Csymbol-mangling-version=v0 $map"
cargo build --quiet -j1 --release --offline --locked --manifest-path "$packet/Cargo.toml"
dep="$CARGO_TARGET_DIR/release/deps"
export CARGO_MANIFEST_DIR="$PWD/$packet" CARGO_PKG_NAME=voteclone
for units in 4 16; do
    mkdir "$out/$units"
    rustc --edition 2021 --crate-name voteclone --crate-type bin \
        -C opt-level=3 -C overflow-checks=on -C lto=thin \
        -C codegen-units="$units" -C symbol-mangling-version=v0 \
        "$map" --emit=obj --out-dir "$out/$units" \
        --extern "bytes=$(echo "$dep"/libbytes-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib)" \
        -Ldependency="$dep" "$packet/clone.rs"
done
