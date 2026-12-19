#!/bin/bash
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?new dependency directory under work}
test ! -e "$out" || exit 2
mode=${3:?choose range or control}
case "$mode" in
    range|control) ;;
    *) exit 2 ;;
esac
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
# Keep the previous vote-drop layout probe. Share the four-byte asset key type with the Action model.
sed -i 's/L_(BTreeSet<u32>)/L_(BTreeSet<crate::types::Asset>)/' "$out/src/vote_global.rs"
if [[ $mode == range ]]; then
    sed -i '/SetPerpDexMaxNUsersWithPositions {/,/^    }/s/m: Unvalidated<u64>/m: Unvalidated<usize>/' "$out/src/vote_global.rs"
    sed -i '/SetPerpDexDailyPxRange {/,/^    }/s/r: Unvalidated<u64>/r: Unvalidated<NonZeroU64>/' "$out/src/vote_global.rs"
fi
cat >>"$out/src/lib.rs" <<'RS'

pub fn retain() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<vote_global::VoteGlobalAction> as *const ());
    black_box(drop_in_place::<validator::CValidatorProfile> as *const ());
    black_box(drop_in_place::<Option<unvalidated::Unvalidated<types::DecimalString>>> as *const ());
    black_box(drop_in_place::<Option<unvalidated::UnvalidatedString>> as *const ());
}
RS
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
sed '/^fn main() {/a\    node115_alt_trading_action_deserialize::retain();' \
    research/work-items/RE-010-alt-action-deserializers/harness/src/main.rs >"$out/main.rs"
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps -Cllvm-args=-threads=3 -Cllvm-args=-import-instr-limit=200 "$out/main.rs"
