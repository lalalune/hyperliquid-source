#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
mode=${3:-full}
[[ $mode == full || $mode == set || $mode == profile ]]
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
sed -i "s/SetOpenInterestCaps(UnvalidatedMap<Coin, u64>)/SetOpenInterestCaps(UnvalidatedMap<Coin, Option<Unvalidated<u64>>>)/" "$out/src/deploy.rs"
sed -i "s/type Prices = UnvalidatedMap<PerpCoin, DecimalString>/type Prices = UnvalidatedMap<Coin, Decimal>/" "$out/src/deploy.rs"
sed -i "s/assets: UnvalidatedVec<AssetWire>/assets: Option<UnvalidatedVec<AssetWire>>/" "$out/src/deploy.rs"
sed -i '/^use std::collections::BTreeSet;/d; /pub struct NetChildVaultPositionsAction {/,/^    }/ {
 s/child_vault_addresses: BTreeSet<Address>/child_vault_addresses: std::collections::BTreeMap<Address, ()>/
 s/assets: UnvalidatedCollection<BTreeSet<Asset>>/assets: crate::unvalidated::UnvalidatedSet<Asset>/
}' "$out/src/payloads.rs"
cat >> "$out/src/lib.rs" <<'RS'

// Keep the same tree operations visible as RE-001-tree-cleanup-3937f60/set.rs.
#[inline(never)]
pub fn retain_trees() {
    std::hint::black_box(std::ptr::drop_in_place::<Action> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<validator::CValidatorProfile> as *const ());
    use types::{Address, Asset};
    std::hint::black_box(std::ptr::drop_in_place::<vote_global::VoteGlobalAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<vote_global::ValidatorL1VoteAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<ValidatorL1UpdateReferenceOracleAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<SetGlobalAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<deploy::SpotDeployAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<SignValidatorSetUpdateAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<deploy::Hip3DeployAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<SendAssetAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<types::TwapDetailsWire> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<SendToEvmWithDataAction> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<AgentSendAssetAction> as *const ());
    std::hint::black_box(std::collections::btree_map::IntoIter::<Address, ()>::next as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<std::collections::BTreeMap<Asset, ()>> as *const ());
}
RS
# Drop layout probes only. The unit-valued map changes the input type.
if [[ $mode == set ]]; then
    sed -i 's/std::collections::BTreeMap<Address, ()>/crate::unvalidated::UnvalidatedSet<Address>/' "$out/src/payloads.rs"
elif [[ $mode == profile ]]; then
    sed -i '/drop_in_place::<validator::CValidatorProfile>/d' "$out/src/lib.rs"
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
cat > "$out/main.rs" <<'RUST'
use node115_alt_trading_action_deserialize::retain_trees;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    retain_trees();
}
RUST
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=4 -Cllvm-args=-import-instr-limit=200 "$out/main.rs"
