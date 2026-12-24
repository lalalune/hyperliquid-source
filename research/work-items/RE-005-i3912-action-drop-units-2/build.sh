#!/bin/bash
# build.sh OUT DEPS UNITS OPTION...: Action drop glue with UNITS codegen units.
# Options: asset_set (a second user of BTreeSet<Asset>'s owned iterator), holder and heavy_raw_vec (see holder.rs),
# or the name of a type whose drop glue stays visible.
set -euo pipefail
p=$(dirname "$0")
out=${1:?new object directory under work}
deps=${2:?dependency directory of RE-005-i3912-action-u8/build.sh}
units=${3:?codegen units}
shift 3
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
# Layout stand-ins of RE-005-node115-action-drop-partitions.
sed -i "s/SetOpenInterestCaps(UnvalidatedMap<Coin, u64>)/SetOpenInterestCaps(UnvalidatedMap<Coin, Option<Unvalidated<u64>>>)/
s/type Prices = UnvalidatedMap<PerpCoin, DecimalString>/type Prices = UnvalidatedMap<Coin, Decimal>/
s/assets: UnvalidatedVec<AssetWire>/assets: Option<UnvalidatedVec<AssetWire>>/" "$out/src/deploy.rs"
sed -i '/^use std::collections::BTreeSet;/d; /pub struct NetChildVaultPositionsAction {/,/^    }/ {
 s/child_vault_addresses: BTreeSet<Address>/child_vault_addresses: std::collections::BTreeMap<Address, ()>/
 s/assets: UnvalidatedCollection<BTreeSet<Asset>>/assets: crate::unvalidated::UnvalidatedSet<Asset>/
}' "$out/src/payloads.rs"
flags=()
{
    echo '#[inline(never)]'
    echo 'pub fn retain() {'
    keep() { echo "    std::hint::black_box($1 as *const ());"; }
    keep 'std::ptr::drop_in_place::<Action>'
    keep 'std::ptr::drop_in_place::<vote_global::VoteGlobalAction>'
    keep 'std::collections::btree_map::IntoIter::<types::Address, ()>::next'
    for o; do
        case $o in
            holder) echo '    holder::keep();';;
            heavy_raw_vec) ;;
            asset_set) keep 'std::collections::btree_set::IntoIter::<types::Asset>::next';;
            *) keep "std::ptr::drop_in_place::<$o>";;
        esac
    done
    echo '}'
    case " $* " in *' holder '*) echo 'pub mod holder;';; esac
} >> "$out/src/lib.rs"
case " $* " in *' holder '*) cp "$p/holder.rs" "$out/src/";; esac
case " $* " in *' heavy_raw_vec '*) flags=(--cfg heavy_raw_vec);; esac
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps"
    -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units="$units"
    --check-cfg 'cfg(heavy_raw_vec)' "${flags[@]}")
for lib in serde const_hex alt_u256 bytes chrono tikv_jemallocator; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    cfg+=(--extern "$lib=${f[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
cat > "$out/main.rs" <<'RUST'
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    node115_alt_trading_action_deserialize::retain();
}
RUST
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" \
    -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=4 "$out/main.rs"
find "$out" -maxdepth 1 -type f ! -name "alt_action_harness.$crate.*.rcgu.o" -delete
