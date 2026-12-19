#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
manifest=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
test ! -e "$out"
# Build the cap-only control or the shared Prices candidate.
mode=${3:-prices}
[[ $mode == prices || $mode == caps || $mode == wrapped || $mode == proxy ]]
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
if [[ $mode == wrapped || $mode == proxy ]]; then
    sed -i "s/SetOpenInterestCaps(UnvalidatedMap<Coin, u64>)/SetOpenInterestCaps(UnvalidatedMap<Coin, Option<Unvalidated<u64>>>)/" "$out/src/deploy.rs"
    sed -i "s/type Prices = UnvalidatedMap<PerpCoin, DecimalString>/type Prices = UnvalidatedMap<Coin, Decimal>/" "$out/src/deploy.rs"
else
    sed -i "s/SetOpenInterestCaps(UnvalidatedMap<Coin, u64>)/SetOpenInterestCaps(UnvalidatedMap<Coin, Option<u64>>)/" "$out/src/deploy.rs"
    if [[ $mode == prices ]]; then
        sed -i "s/UnvalidatedMap<Coin, Decimal>/Prices/g" "$out/src/deploy.rs"
    fi
fi
if [[ $mode == proxy ]]; then
    sed -i "s/assets: UnvalidatedVec<AssetWire>/assets: Option<UnvalidatedVec<AssetWire>>/" "$out/src/deploy.rs"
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
cp "${manifest%/*}/src/main.rs" "$out/main.rs"
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 -Cllvm-args=-import-instr-limit=200 "$out/main.rs"
