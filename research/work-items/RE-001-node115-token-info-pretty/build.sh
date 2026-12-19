#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-004-node115-token-info-writers/harness
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
out=$1/jsong
mkdir -p "$out"
cp -RT src/node-runtime/vendor/serde_json-1.0.154/src "$out/json"
sed -i '619s/inline/inline(never)/' "$out/json/ser.rs"
args=()
for lib in serde_core itoa memchr zmij; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --remap-path-prefix="$out/json=serde_json/src" --crate-name serde_json --crate-type rlib --cfg 'fast_arithmetic="64"' --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' -L "dependency=$d" "${args[@]}" --out-dir "$out" "$out/json/lib.rs"
args=(--extern "serde_json=$out/libserde_json.rlib")
for lib in chrono serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/toke
mkdir -p "$out"
rustc +1.95.0 -O --edition=2021 --crate-name hex_text --crate-type=rlib -Coverflow-checks=yes "$base/u/src/lib.rs" --out-dir "$out"
args+=(--extern "hex_text=$out/libhex_text.rlib")
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
    -Cllvm-args=-threads=3 -Csave-temps -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
