#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
test ! -e "$out" || exit 2
mode=${3:-base}
manifest=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
if [[ $mode == base ]]; then
test ! -e "$deps" || exit 2
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "${manifest%/*}/src/main.rs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" cargo +1.95.0 build --jobs 5 \
    --target-dir "$deps" --target x86_64-unknown-linux-gnu --offline --locked --release \
    --manifest-path "$manifest" --bin alt-action-harness
else
    [[ $mode == user || $mode == amount ]] || exit 2
fi
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
sed -i '/^use std::collections::BTreeSet;/d; /pub struct NetChildVaultPositionsAction {/,/^    }/ {
 s/child_vault_addresses: BTreeSet<Address>/child_vault_addresses: crate::unvalidated::UnvalidatedSet<Address>/
 s/assets: UnvalidatedCollection<BTreeSet<Asset>>/assets: crate::unvalidated::UnvalidatedSet<Asset>/
}' "$out/src/payloads.rs"
if [[ $mode == amount ]]; then
    sed -i '/pub struct SubAccountSpotTransferAction {/,/^    }/s/amount: UnvalidatedString/amount: Amount/' "$out/src/payloads.rs"
fi
if [[ $mode != base ]]; then
    sed -i '/pub struct SubAccountSpotTransferAction {/,/^    }/s/sub_account_user: Address/sub_account_user: crate::vote_global::User/
 /pub struct ApproveBuilderFeeAction {/,/^    }/s/builder: Address/builder: crate::vote_global::User/' "$out/src/payloads.rs"
fi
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
sed '/^fn main() {/a\    use node115_alt_trading_action_deserialize::types::{Address, Asset};\n    black_box(std::collections::btree_set::IntoIter::<Address>::next as *const ());\n    black_box(std::ptr::drop_in_place::<std::collections::BTreeSet<Asset>> as *const ());' \
    "${manifest%/*}/src/main.rs" > "$out/main.rs"
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -Cllvm-args=-import-instr-limit=200 "$out/main.rs"
