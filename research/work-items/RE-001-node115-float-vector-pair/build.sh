#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
q=$1/float-deps
mkdir -p "$q"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$q/"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0/src "$q/src"
# Keep the original Location at encode.rs:525.
grep -q 'fn from(se: &Serializer<W, C>) -> Self' "$q/src/encode.rs"
sed -i '481s/fn from/#[inline(always)] fn from/' "$q/src/encode.rs"
args=()
for lib in serde byteorder rmp; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 -O --edition=2021 --crate-name rmp_serde --crate-type=rlib -Coverflow-checks=yes -Cembed-bitcode=yes "$q/src/lib.rs" --out-dir "$q" -L "dependency=$d" "${args[@]}"
args=(--extern "rmp_serde=$q/librmp_serde.rlib")
for lib in chrono serde rmp tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/float-pair
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=4 -Cllvm-args=-import-instr-limit=100 \
    -Cllvm-args=-threads=2 --emit=obj -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" --crate-name pair "$p/pair.rs"
