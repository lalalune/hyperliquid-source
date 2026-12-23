#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-001-node115-function-owners/dynamic-cloid
out=${1:?fresh work/ subdirectory}
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out/src"
b=research/work-items/RE-007-i3920-tracker-bool-field
sed "s|@ROOT@|$PWD|g" "$b/Cargo.toml.in" >"$out/Cargo.toml"
sed -i '/^\[dependencies\]/a rmp = "=0.8.14"' "$out/Cargo.toml"
sed -i "/^\[dependencies\]/a impl-serde = { path = \"$PWD/src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0\" }" "$out/Cargo.toml"
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/"
vendor=src/node-runtime/vendor/rmp-serde-1.3.0
cp "$vendor/LICENSE" "$out/"
{
    sed '/^use node115_alt/,$d' research/work-items/RE-001-i3929-tif-option-field/probe.rs
    echo "use serde::ser::SerializeStruct;"
    cat research/work-items/RE-001-node115-function-owners/direct-amount/probe.rs
    sed "/^type Encoder/,\$d" "$d/probe.rs"
    cat research/work-items/RE-001-node115-function-owners/direct-order-record/probe.rs
} >"$out/src/lib.rs"
sed -i '/^        unsafe fn dealloc/,/^        }/s/^            )$/            ); std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::Release);/' "$out/src/lib.rs"
cp "$d/Cargo.lock" "$out/"
sed -i '/^name = "alt-action-harness"/,/^$/ { /^dependencies = \[/a\ "rmp",
}' "$out/Cargo.lock"
cat >> "$out/src/lib.rs" <<'RS'
#[no_mangle]
pub fn reserve_orders(rows: &mut Vec<[u64; 21]>, extra: usize) {
    rows.reserve(extra)
}
RS
sed "/^#\[no_mangle\]/d" research/work-items/RE-012-info-amount-chain-115/amount.rs > "$out/amount.rs"
rustc +1.95.0 --crate-type rlib --edition 2021 -O -Coverflow-checks=yes "$out/amount.rs" --out-dir "$out"
if [[ ${2:-} == negative ]]; then sed -i "s/triggerPx/triggerPy/g;s/price: Amount, size: Amount/size: Amount, price: Amount/g" "$out/src/lib.rs"; fi
cd "$out"
cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu --target-dir target --lib -- --emit=obj -Csave-temps -Copt-level=3 -Cpasses=argpromotion -Ccodegen-units=1 -Cllvm-args=-inline-threshold=100 --extern amount=libamount.rlib
