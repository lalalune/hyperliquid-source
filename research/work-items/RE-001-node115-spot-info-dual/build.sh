#!/bin/bash
set -eu
mkdir -p "$1"
p=$(dirname "$0")
base=research/work-items/RE-006-node115-orderbook-twap-writers
r=$(realpath "$1")
cp -RT "$base/harness" "$r/harness"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0 "$r/rmp-serde-1.3.0"
sed -i -e 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde-1.3.0|' -e "s|../../../../src/|$PWD/src/|g" -e "s|../../RE-012-|$PWD/research/work-items/RE-012-|g" "$r/harness/Cargo.toml"
sed -i '/^    fn serialize_newtype_struct.*self, name:/i\    #[inline(never)]' "$r/rmp-serde-1.3.0/src/encode.rs"
sed -i '319i\    #[inline(never)]
335i\    #[inline(never)]' "$r/rmp-serde-1.3.0/src/encode.rs"
cargo +1.95.0 build --manifest-path "$r/harness/Cargo.toml" --target-dir "$1" --locked --offline --release -j4
d=$1/release/deps
args=()
for lib in chrono serde_json serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
for mode in json msgpack; do
    out=$1/$mode
    mkdir -p "$out"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 \
        -Cllvm-args=-threads=4 -Csave-temps -Clto=thin -Clinker=true --cfg "$mode" \
        --out-dir "$out" -L "dependency=$d" "${args[@]}" "$p/replies.rs"
done
