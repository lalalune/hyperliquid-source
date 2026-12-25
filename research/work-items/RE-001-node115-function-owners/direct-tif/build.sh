#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-001-node115-function-owners/dynamic-tif
out=${1:?fresh work/ subdirectory}
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out/src"
b=research/work-items/RE-007-i3920-tracker-bool-field
cp "$b/Cargo.lock" "$out/"
sed "s|@ROOT@|$PWD|g" "$b/Cargo.toml.in" >"$out/Cargo.toml"
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/"
vendor=src/node-runtime/vendor/rmp-serde-1.3.0
cp "$vendor/LICENSE" "$out/"
{
    sed '/^type Encoder/,$d' research/work-items/RE-001-i3929-tif-option-field/probe.rs
    cat "$d/probe.rs"
} >"$out/src/lib.rs"
sed -i "s/&'static mut Buffer/Vec<u8>/" "$out/src/lib.rs"
cat >> "$out/src/lib.rs" <<'RS'
#[no_mangle]
pub fn reserve_orders(rows: &mut Vec<[u64; 21]>, extra: usize) {
    rows.reserve(extra)
}
#[no_mangle]
pub fn write_tif(v: &Tif, s: &mut Encoder) -> Result<(), rmp_serde::encode::Error> {
    serde::Serialize::serialize(v, s)
}
#[no_mangle]
pub fn write_text(v: &str, s: &mut Encoder) -> Result<(), rmp_serde::encode::Error> {
    serde::Serialize::serialize(v, s)
}
#[no_mangle]
pub static TIF_WRITER: fn(&Tif, &'static mut Encoder) -> Result<(), rmp_serde::encode::Error> =
    serde::Serialize::serialize;
RS
cd "$out"
cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu --target-dir target --lib -- --emit=obj -Csave-temps -Copt-level=3 -Ccodegen-units=1
