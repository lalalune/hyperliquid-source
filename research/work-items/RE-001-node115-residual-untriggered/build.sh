#!/bin/bash
set -eu
root=$1
base=$root/order/state
mkdir -p "$root/order"
cp -R research/work-items/RE-008-fam-a-order-decoders/state "$base"
python3 - "$base" "${2:-target}" <<'PY'
from pathlib import Path
import sys
base=Path(sys.argv[1])
p=base/'l/src/book.rs'
s=p.read_text()
a='#[serde(rename = "s")] TrailingStop(TrailingStopOrder<M>)'
b='#[serde(rename = "t")] Trigger(TriggerOrder<M>)'
assert s.count(a+', '+b)==1
if 'original' not in sys.argv:
    trigger = b.replace('"t"', '"s"')
    trailing = a.replace('"s"', '"t"')
    p.write_text(s.replace(a+', '+b,trigger+', '+trailing))
p=base/'l/src/lib.rs'
s=p.read_text()
a=s.index('pub fn exercise_all(b: &[u8]) {')
b=s.index('\n}',a)
p.write_text(s[:a]+'''pub fn exercise_all(b: &[u8]) {
    use book::{UntriggeredOrder, PerpMarket, SpotMarket};
    let _ = std::hint::black_box(rmp_serde::from_slice::<UntriggeredOrder<PerpMarket>>(b));
    let _ = std::hint::black_box(rmp_serde::from_slice::<UntriggeredOrder<SpotMarket>>(b));'''+s[b:])
PY
p=$base
mkdir -p "$root/abi" "$root/first"
abi=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
"${rust[@]}" --crate-type=rlib --out-dir "$root/abi" "$abi"
export CARGO_TARGET_DIR=$PWD/$root/target
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$PWD=/rebuild"
(cd "$p" && cargo +1.95.0 build --lib -p fam_a_decode --offline --release --locked -j 4)
deps=$CARGO_TARGET_DIR/release/deps
libs=("$deps"/libfam_a_decode-*.rlib)
test "${#libs[@]}" = 1
for pass in first repeat; do
    mkdir -p "$root/$pass"
    "${rust[@]}" -Csave-temps -Ccodegen-units=16 -Clto=thin -Csymbol-mangling-version=v0 \
        --emit=link --extern jem_abi="$root/abi/libjem_abi.rlib" --out-dir "$root/$pass" \
        -L dependency="$deps" --extern alt_state_decode="${libs[0]}" \
        --crate-name fam_a_decode_bin research/work-items/RE-001-node115-residual-perp-visitor/probe.rs
done
