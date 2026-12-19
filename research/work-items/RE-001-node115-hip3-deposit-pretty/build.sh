#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-007-node115-dex-registry-identity-batch
cargo +1.95.0 build --manifest-path "$base-4/harness/Cargo.toml" --release --locked --offline -j2 --target-dir "$1"
cargo +1.95.0 build -p indexmap --manifest-path "$base-10/harness/Cargo.toml" --release --locked --offline -j2 --target-dir "$1/dexdeps"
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
j=$1/dexdeps/release/deps
args+=(-L "dependency=$j" --extern "indexmap=$(echo "$j"/libindexmap-*.rlib)")
for lib in impl_serde serde rmp_serde tikv_jemallocator; do
    args+=(--extern "$lib=$(echo "$d"/lib$lib-*.rlib)")
done
for limit in 16; do
    out=$1/gcgu$limit
    mkdir -p "$out"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=$limit \
        -Cllvm-args=-import-instr-limit=100 -Cllvm-args=-threads=2 -Csave-temps -Clto=thin -Clinker=true \
        --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
done
