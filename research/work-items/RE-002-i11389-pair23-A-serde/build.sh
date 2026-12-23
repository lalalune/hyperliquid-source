#!/bin/bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=$1
tr=x86_64-unknown-linux-gnu
mkdir -p "$out"
base=${2:-"$out/target"}
d=research/work-items/RE-002-node115-serde-family-b/harness
cargo +1.95.0 build -j1 --offline --locked --release --target "$tr" --target-dir "$base" --manifest-path "$d/l/Cargo.toml"
deps="$base/$tr/release/deps"
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
v=src/global-constants/vendor
flags=(--target "$tr" --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 "${flags[@]}" --crate-name memchr --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="alloc"' --out-dir "$out" "$v/memchr-2.8.2/src/lib.rs"
rustc +1.95.0 "${flags[@]}" --crate-name jem_abi --crate-type rlib -Cembed-bitcode=yes --out-dir "$out" research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
flags+=(-L dependency="$deps" -L dependency="$base/release/deps")
opts=(--extern "memchr=$out/libmemchr.rlib")
for dep in itoa serde_core zmij; do opts+=(--extern "$dep=$(one "$deps"/lib"$dep"-*.rlib)"); done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type rlib -Cembed-bitcode=yes \
    "${opts[@]}" --cfg 'feature="std"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
    --cfg 'feature="default"' --cfg 'fast_arithmetic="64"' --out-dir "$out" "$v/serde_json-1.0.152/src/lib.rs"
mkdir -p "$out"/{fees,unsigned}
flags+=(-Csave-temps -Clto=thin -Clinker=true -L dependency="$out")
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=6 --extern jem_abi="$out/libjem_abi.rlib" \
    --extern family_b="$(one "$deps"/libfamily_b-*.rlib)" --extern serde_json="$out/libserde_json.rlib" \
    --out-dir "$out/fees" "$p/fees.rs"
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=16 --extern serde="$(one "$deps"/libserde-*.rlib)" \
    --extern rmp_serde="$(one "$deps"/librmp_serde-*.rlib)" --out-dir "$out/unsigned" "$p/unsigned.rs"
