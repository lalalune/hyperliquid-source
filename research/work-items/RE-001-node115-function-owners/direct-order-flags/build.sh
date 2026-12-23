#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work/ subdirectory}
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out/src"
b=research/work-items/RE-007-i3920-tracker-bool-field
cp "$b/Cargo.lock" "$out/"
sed "s|@ROOT@|$PWD|g" "$b/Cargo.toml.in" >"$out/Cargo.toml"
cp -r src/node115-db/vendor/rmp-0.8.14 "$out/"
sed -i '/^\[dependencies\]/a rmp = "=0.8.14"' "$out/Cargo.toml"
sed -i '/^name = "alt-action-harness"/,/^$/ { /^dependencies = \[/a\ "rmp",
}' "$out/Cargo.lock"
vendor=src/node-runtime/vendor/rmp-serde-1.3.0
cp "$vendor/LICENSE" "$out/"
{
    sed '/^use node115_alt/,$d' research/work-items/RE-001-i3929-tif-option-field/probe.rs
    cat research/work-items/RE-001-node115-function-owners/direct-order-flags/probe.rs
} >"$out/src/lib.rs"
if [[ ${2:-} == negative ]]; then
    sed -i "s/if value {/if !value {/" "$out/src/lib.rs"
fi
cd "$out"
cargo +1.95.0 rustc --locked --offline --release --target x86_64-unknown-linux-gnu --target-dir target --lib -- --emit=obj -Csave-temps -Copt-level=3 -Cpasses=argpromotion -Ccodegen-units=1
