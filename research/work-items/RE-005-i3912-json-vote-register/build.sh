#!/bin/bash
set -euo pipefail
out=$1
mode=$3
case "$mode" in
    candidate|required|plain|profile|wrapped) ;;
    *) exit 2 ;;
esac
d="$2"/deps/x86_64-unknown-linux-gnu/release/deps
mkdir "$out"
cat >"$out/main.rs" <<'RS'
use node115_alt_trading_action_deserialize::{vote_global::VoteGlobalAction,validator::CValidatorAction};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    io_error_users();
    black_box(serde_json::from_str::<VoteGlobalAction> as fn(_) -> _);
    black_box(serde_json::from_str::<CValidatorAction> as fn(_) -> _);
}
RS
sed -n '/^pub trait DropsIoError {/,/^#\[cfg(feature = "json")\]/p' research/work-items/RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs |
 sed '/^#\[cfg(feature = "json")\]/d; /^\/\/\//d; s/size_of::/std::mem::size_of::/g' >>"$out/main.rs"
extra=(--cfg 'feature="io-drop-value"')
if [[ $mode == plain ]]; then
    sed -i '/^    io_error_users();/d' "$out/main.rs"
fi
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$2"/deps/release/deps -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
cp -r src/node115-alt-trading-action-deserialize/src "$out/src"
if [[ $mode != required ]]; then
sed -i '0,/^        unjailed: bool/{ /^        unjailed: bool/i\        #[serde(default)]
}' "$out/src/validator.rs"
fi
if [[ $mode == profile || $mode == wrapped ]]; then
sed -i '/pub delegations_disabled: bool/i\    #[serde(default)]' "$out/src/validator.rs"
sed -i '/pub commission_bps: u64/i\    #[serde(default = "profile_fee")]' "$out/src/validator.rs"
echo 'fn profile_fee() -> u64 { 10_000 }' >>"$out/src/validator.rs"
fi
if [[ $mode == profile ]]; then
sed -i '/pub struct CValidatorProfile {/,/^}/s/: UnvalidatedString,/: String,/' "$out/src/validator.rs"
fi
for lib in serde const_hex alt_u256 bytes chrono;do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
cfg+=(--extern "$crate=$out/lib$crate.rlib")
for lib in serde_json tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
rustc +1.95.0 "${cfg[@]}" "${extra[@]}" --crate-name vote_json -Clto=thin -Csave-temps -Cllvm-args=-threads=3 "$out/main.rs"
