#!/usr/bin/env bash
set -eu
p=research/work-items/RE-005-i3912-vote-fee-json
out=$1
mkdir "$out"
tr=x86_64-unknown-linux-gnu
base=$3/target
deps=$base/$tr/release/deps
j=$2/$tr/release/deps
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
v=src/global-constants/vendor
flags=(--target "$tr" --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 "${flags[@]}" --crate-name memchr --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="alloc"' --out-dir "$out" "$v/memchr-2.8.2/src/lib.rs"
flags+=(-L dependency="$deps" -L dependency="$base/release/deps")
cp -r "$v/serde_json-1.0.152" "$out/json"
sed -i '529s/parse_escape(/slice_escape(/; /^fn parse_escape</i#[inline(always)]' "$out/json/src/read.rs"
cat >>"$out/json/src/read.rs" <<'EOF'
#[inline(never)]
fn slice_escape(read:&mut SliceRead<'_>,validate:bool,scratch:&mut Vec<u8>) -> Result<()> {
    parse_escape(read,validate,scratch)
}
EOF
opts=(--extern "memchr=$out/libmemchr.rlib")
for dep in itoa serde_core zmij; do opts+=(--extern "$dep=$(one "$deps"/lib"$dep"-*.rlib)"); done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json -Ccodegen-units=16 --crate-type rlib -Cembed-bitcode=yes \
    "${opts[@]}" --cfg 'feature="std"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
    --cfg 'feature="default"' --cfg 'fast_arithmetic="64"' --out-dir "$out" "$out/json/src/lib.rs"
sed '/fn main() {/a\    use serde_json::de::{Read, StrRead};\n    std::hint::black_box(StrRead::parse_str_raw as *const ());' "$p/main.rs" >"$out/main.rs"
for variant in full strict six; do
    units=10
    if [ "$variant" = six ]; then units=6; fi
    main=$out/main.rs
    if [ "$variant" = strict ]; then main=$p/main.rs; fi
    mkdir "$out/$variant"
    rustc +1.95.0 "${flags[@]}" --crate-name fees -Csave-temps -Ccodegen-units="$units" -Clto=thin \
        -Cllvm-args=-threads=4 -L dependency="$out" -L dependency="$j" \
        --extern tikv_jemallocator="$(one "$j"/libtikv_jemallocator-*.rlib)" \
        --extern family_b="$(one "$deps"/libfamily_b-*.rlib)" --extern serde_json="$out/libserde_json.rlib" \
        --out-dir "$out/$variant" "$main"
done
