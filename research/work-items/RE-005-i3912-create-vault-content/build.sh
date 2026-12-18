#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
test ! -e "$out" && test ! -e "$deps" || exit 2
manifest=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "${manifest%/*}/src/main.rs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" cargo +1.95.0 build --jobs 5 \
    --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release \
    --manifest-path "$manifest" --bin alt-action-harness
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
sed -i '/^    pub struct CreateVaultAction {/,/^    }/ {
 /pub max_usdc_fee:/i\        #[serde(default)]
}' "$out/src/payloads.rs"
sed -i "s/max_usdc_fee: Option<u64>/max_usdc_fee: Option<Unvalidated<u64>>/" "$out/src/payloads.rs"
sed -i "/pub struct CreateVaultAction {/,/^    }/s/initial_usd: Units/initial_usd: Unvalidated<u64>/" "$out/src/payloads.rs"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
for lib in serde const_hex alt_u256 bytes chrono; do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
for lib in serde_json rmp_serde tikv_jemallocator;do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 research/work-items/RE-010-alt-action-deserializers/harness/src/main.rs
