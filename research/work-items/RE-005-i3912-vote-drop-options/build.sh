#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
test ! -e "$out" || exit 2
mode=${3:?choose plain, oracle, dex, neither, no-vote, or no-decimal}
case "$mode" in
    plain|oracle|dex|neither|no-vote|no-decimal) ;;
    *) exit 2 ;;
esac
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
# Private destruction probe. Share the four-byte asset key type with the Action model.
sed -i 's/L_(BTreeSet<u32>)/L_(BTreeSet<crate::types::Asset>)/' "$out/src/vote_global.rs"
if [[ $mode == dex ]]; then
    # A separately retained optional string type for the five DEX arms.
    sed -i '/SetPerpDexTransferLimits {/,/Vv_(bool)/s/Option<UnvalidatedString>/Option<Unvalidated<PerpCoin>>/' "$out/src/vote_global.rs"
fi
cat >>"$out/src/lib.rs" <<'RS'

pub fn retain() {
    use vote_global::*;
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<VoteGlobalAction> as *const ());
    black_box(drop_in_place::<ValidatorL1VoteAction> as *const ());
    black_box(drop_in_place::<validator::CValidatorProfile> as *const ());
    black_box(drop_in_place::<Option<ValidatorL1VoteAction>> as *const ());
    black_box(drop_in_place::<Option<unvalidated::Unvalidated<types::DecimalString>>> as *const ());
    black_box(drop_in_place::<Option<unvalidated::Unvalidated<PerpCoin>>> as *const ());
    black_box(drop_in_place::<UnvalidatedReferenceOracleConfigChange> as *const ());
}
RS
if [[ $mode != oracle ]]; then
    sed -i '/drop_in_place::<UnvalidatedReferenceOracleConfigChange>/d' "$out/src/lib.rs"
fi
if [[ $mode != dex ]]; then
    sed -i '/drop_in_place::<Option<unvalidated::Unvalidated<PerpCoin>>>/d' "$out/src/lib.rs"
fi
if [[ $mode == neither || $mode == no-vote ]]; then
    sed -i '/drop_in_place::<Option<ValidatorL1VoteAction>>/d' "$out/src/lib.rs"
fi
if [[ $mode == neither || $mode == no-decimal ]]; then
    sed -i '/drop_in_place::<Option<unvalidated::Unvalidated<types::DecimalString>>>/d' "$out/src/lib.rs"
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
cat > "$out/main.rs" <<'RS'
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {node115_alt_trading_action_deserialize::retain();}
RS
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=3 -Cllvm-args=-import-instr-limit=200 "$out/main.rs"
