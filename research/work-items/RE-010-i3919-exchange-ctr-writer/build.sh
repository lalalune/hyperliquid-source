#!/usr/bin/env bash
# Compile only. Use a new repository-relative directory for each run.
set -euo pipefail
p=research/work-items/RE-010-i3919-exchange-ctr-writer
s=research/work-items/RE-010-i3919-exchange-locus-sinks
r=research/work-items/RE-010-i3919-exchange-counter-fields
bash "$s/build.sh" "$1"
d=$1/release/deps
b=$1/borrow
c=$1/stamp
out=$1/encoder
mkdir "$out"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0/{src,README.md} "$out/"
# Set inline hints on SerializeStruct::serialize_field and serialize_u64.
python3 - "$out/src/encode.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
src = p.read_text()
start = src.index(" SerializeStruct for Compound<")
i = src.index("#[inline]\n    fn serialize_field", start)
src = src[:i] + src[i:].replace("#[inline]", "#[inline(always)]", 1)
i = src.index("    fn serialize_u64(self, v: u64)")
p.write_text(src[:i] + "    #[inline(always)]\n" + src[i:])
PY
flags=(--edition=2021 -O -Coverflow-checks=yes -L "dependency=$d" --extern "serde=$(echo "$d"/libserde-*.rlib)")
lib=(-Cembed-bitcode=yes --crate-type=rlib)
rustc +1.95.0 "${flags[@]}" "${lib[@]}" --crate-name rmp_serde --out-dir "$out" \
    --extern "rmp=$b/librmp.rlib" --extern "byteorder=$(echo "$d"/libbyteorder-*.rlib)" "$out/src/lib.rs"
for variant in mixed scalar reversed; do
    o=$1/$variant
    mkdir "$o"
    cat "$s/locus.rs" "$r/group.rs" "$r/counters.rs" >"$o/locus.rs"
    case $variant in
        mixed) cat "$p/ctr.rs" ;;
        scalar) sed 's/: Count,/: u64,/' "$p/ctr.rs" ;;
        reversed) sed -E 's/: Count,/: u64,/; s/(to|so|ad): u64,/\1: Count,/' "$p/ctr.rs" ;;
    esac >>"$o/locus.rs"
    args=("${flags[@]}" -L "dependency=$c" -L "dependency=$b" -L "dependency=$o"
          --extern "rmp_serde=$out/librmp_serde.rlib" --out-dir "$o")
    rustc +1.95.0 "${args[@]}" "${lib[@]}" --extern "chrono=$c/libchrono.rlib" "$o/locus.rs"
    rustc +1.95.0 "${args[@]}" -Ccodegen-units=8 -Csave-temps -Clto=thin -Clinker=true \
        --extern "locus=$o/liblocus.rlib" "$p/borrow.rs"
done
