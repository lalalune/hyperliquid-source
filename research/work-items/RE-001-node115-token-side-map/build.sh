#!/bin/bash
set -eu
p=$(dirname "$0")
harness=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
q=$1/token-deps
mkdir -p "$q"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$q/"
# Give the constant tuple length its own inline instance. Dynamic
# lengths still use the out-of-line rmp function.
cp -RT src/node115-db/vendor/rmp-0.8.14 "$q/rmp"
sed -i '/^fn write_marker/i#[inline(always)]
/^pub fn write_array_len</i#[inline(never)]' "$q/rmp/src/encode/mod.rs"
python3 - "$q/rmp/src/encode/mod.rs" <<'END'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
i=s.index("pub fn write_array_len<")
j=s.index("\n}",i)+2
p.write_text(s+"\n#[inline(always)]\n"+s[i:j].replace("write_array_len","write_tuple_len")+"\n")
END
rustc +1.95.0 -O --edition=2021 --crate-name rmp --crate-type=rlib --cfg 'feature="std"' -Coverflow-checks=yes -Cembed-bitcode=yes "$q/rmp/src/lib.rs" --out-dir "$q" -L "dependency=$d" --extern num_traits="$(echo "$d"/libnum_traits-*.rlib)" --extern paste="$(echo "$d"/libpaste-*.so)" --extern byteorder="$(echo "$d"/libbyteorder-*.rlib)"
mkdir -p "$q"; cp -RT src/node-runtime/vendor/rmp-serde-1.3.0/src "$q/src"
sed -i 's/^struct FallibleWriter/pub struct FallibleWriter/;709s/write_array_len/write_tuple_len/;704s@fn serialize_tuple@#[inline(always)] fn serialize_tuple@' "$q/src/encode.rs"
sed -i "319s/fn serialize_element/#[inline(never)] fn serialize_element/" "$q/src/encode.rs"
args=(--extern rmp="$q/librmp.rlib")
for lib in serde byteorder; do
    files=("$d"/lib"$lib"-*.rlib)
    args+=(--extern "$lib=${files[0]}")
done
rustc +1.95.0 -O --edition=2021 --crate-name rmp_serde --crate-type=rlib -Coverflow-checks=yes -Cembed-bitcode=yes "$q/src/lib.rs" --out-dir "$q" -L "dependency=$d" "${args[@]}"
args=(--extern "rmp_serde=$q/librmp_serde.rlib" --extern "rmp=$q/librmp.rlib" -L "dependency=$q")
for lib in chrono serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
out=$1/token-pair
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=2 -Cllvm-args=-import-instr-limit=100 \
    -Cllvm-args=-threads=2 --emit=obj -Clto=thin -Clinker=true --out-dir "$out" -L "dependency=$d" "${args[@]}" --crate-name pair "$p/pair.rs"
