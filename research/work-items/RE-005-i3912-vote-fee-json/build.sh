#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
out=$1
mkdir "$out"
tr=x86_64-unknown-linux-gnu
base=$out/target
d=research/work-items/RE-002-node115-serde-family-b/harness
cargo +1.95.0 build -j4 --offline --locked --release --target "$tr" --target-dir "$base" --manifest-path "$d/l/Cargo.toml"
deps=$base/$tr/release/deps
j=$2/$tr/release/deps
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
v=src/global-constants/vendor
flags=(--target "$tr" --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 "${flags[@]}" --crate-name memchr --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="alloc"' --out-dir "$out" "$v/memchr-2.8.2/src/lib.rs"
flags+=(-L dependency="$deps" -L dependency="$base/release/deps")
opts=(--extern "memchr=$out/libmemchr.rlib")
for dep in itoa serde_core zmij; do opts+=(--extern "$dep=$(one "$deps"/lib"$dep"-*.rlib)"); done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type rlib -Cembed-bitcode=yes \
    "${opts[@]}" --cfg 'feature="std"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
    --cfg 'feature="default"' --cfg 'fast_arithmetic="64"' --out-dir "$out" "$v/serde_json-1.0.152/src/lib.rs"
for variant in full units newer; do
    u=6
    json=$out/libserde_json.rlib
    if [ "$variant" = units ]; then u=16; fi
    if [ "$variant" = newer ]; then json=$(one "$deps"/libserde_json-*.rlib); fi
    mkdir "$out/$variant"
    rustc +1.95.0 "${flags[@]}" --crate-name fees -Csave-temps -Ccodegen-units=$u -Clto=thin \
        -Cllvm-args=-threads=4 -L dependency="$out" -L dependency="$j" \
        --extern tikv_jemallocator="$(one "$j"/libtikv_jemallocator-*.rlib)" \
        --extern family_b="$(one "$deps"/libfamily_b-*.rlib)" --extern serde_json="$json" \
        --out-dir "$out/$variant" "$p/main.rs"
done
