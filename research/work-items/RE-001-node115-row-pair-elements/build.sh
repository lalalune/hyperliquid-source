#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-006-node115-orderbook-twap-writers/harness
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --target-dir "$1" --release --locked --offline -j2
d=$1/release/deps
q=$1/row-deps
out=$1/row-pairs
mkdir -p "$q" "$out"
cp -RT src/node115-db/vendor/rmp-0.8.14 "$q/rmp"
cp -RT src/node-runtime/vendor/rmp-serde-1.3.0/src "$q/src"
cp src/node-runtime/vendor/rmp-serde-1.3.0/README.md "$q/"
# Keep the checked-add line number. Split the two call sites to give
# the static tuple header and buffered fallback independent inline hints.
python3 - "$q" <<'PY'
from pathlib import Path
import sys
q = Path(sys.argv[1])
p = q / "rmp/src/encode/mod.rs"
s = p.read_text()
a = s.index("pub fn write_array_len<")
b = s.index("\n}", a) + 2
header = s[a:b].replace("write_array_len", "write_tuple_len")
s = s[:a] + "#[inline(never)]\n" + s[a:]
s = s.replace("fn write_marker<", "#[inline(always)]\nfn write_marker<")
p.write_text(s + "\n#[inline(always)]\n" + header + "\n")
p = q / "src/encode.rs"
lines = p.read_text().splitlines(keepends=True)
for n, old, new in [
    (520, "fn serialize_element", "#[inline(never)] fn serialize_element"),
    (704, "fn serialize_tuple", "#[inline(always)] fn serialize_tuple"),
    (709, "write_array_len", "write_tuple_len"),
    (787, "iter.try_for_each(|item| serializer.serialize_element(&item))?;",
          "for item in iter { serializer.serialize_element(&item)?; }"),
    (1252, "struct FallibleWriter", "pub struct FallibleWriter"),
]:
    assert old in lines[n-1], (n, lines[n-1])
    lines[n-1] = lines[n-1].replace(old, new)
p.write_text("".join(lines))
PY
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
flags=(--edition=2021 -O -Coverflow-checks=yes -L "dependency=$d")
libs=(--crate-type=rlib -Cembed-bitcode=yes --out-dir "$q" --extern byteorder="$(one "$d"/libbyteorder-*.rlib)")
rustc +1.95.0 "${flags[@]}" "${libs[@]}" --crate-name rmp --cfg 'feature="std"' \
    --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" --extern paste="$(one "$d"/libpaste-*.so)" "$q/rmp/src/lib.rs"
shared=(--extern rmp="$q/librmp.rlib" --extern serde="$(one "$d"/libserde-*.rlib)")
rustc +1.95.0 "${flags[@]}" "${libs[@]}" "${shared[@]}" --crate-name rmp_serde "$q/src/lib.rs"
for shape in bundle quorum; do
    mkdir -p "$out/$shape"
    rustc +1.95.0 -L "dependency=$q" "${flags[@]}" "${shared[@]}" --crate-name seq \
        --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" --extern rmp_serde="$q/librmp_serde.rlib" \
        -Ccodegen-units=6 -Cpasses=codegenprepare -Cllvm-args=-import-instr-limit=300 -Cllvm-args=-threads=2 --emit=obj -Clto=thin -Clinker=true --out-dir "$out/$shape" "$p/$shape.rs"
done
