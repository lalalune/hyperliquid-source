#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
out=$1/jsonfill
mkdir -p "$out"
cp -RT src/node-runtime/vendor/serde_json-1.0.154/src "$out/json"
sed -i '691s/inline/inline(always)/' "$out/json/ser.rs"
args=()
for lib in serde_core itoa memchr zmij; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --remap-path-prefix="$out/json=serde_json/src" --crate-name serde_json --crate-type rlib --cfg 'fast_arithmetic="64"' --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' -L "dependency=$d" "${args[@]}" --out-dir "$out" "$out/json/lib.rs"
args=(--extern "serde_json=$out/libserde_json.rlib")
for lib in serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/fill
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-threads=3 -Csymbol-mangling-version=v0 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
