#!/usr/bin/env bash
# RE-005 #3912. build.sh OUT DEPS [LIMIT]: one ThinLTO build of the Action decoders, run from the repository root.
# DEPS is the target directory of the locked RE-010 harness build (made here when it does not exist).
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?dependency directory under work}
limit=${3:-300}
test ! -e "$out"
harness=research/work-items/RE-010-alt-action-deserializers/harness
if [[ ! -d $deps ]]; then
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 4 --target-dir "$deps" \
        --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$harness/Cargo.toml" --bin alt-action-harness
fi
mkdir "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
# Field types established by RE-005-i3912-dex-vote-readers: usize for the user count, NonZeroU64 for the price
# range. The set in L_ uses the asset key type of the Action model.
v=$out/src/vote_global.rs
sed -i -e 's/L_(BTreeSet<u32>)/L_(BTreeSet<crate::types::Asset>)/' \
    -e '/SetPerpDexMaxNUsersWithPositions {/,/^    }/s/m: Unvalidated<u64>/m: Unvalidated<usize>/' \
    -e '/SetPerpDexDailyPxRange {/,/^    }/s/r: Unvalidated<u64>/r: Unvalidated<NonZeroU64>/' "$v"
grep -q 'm: Unvalidated<usize>' "$v"
grep -q 'r: Unvalidated<NonZeroU64>' "$v"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps" -Copt-level=3
     -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
add() {
    local lib f
    for lib in "$@"; do
        f=("$d"/lib"$lib"-*.rlib)
        test "${#f[@]}" = 1
        cfg+=(--extern "$lib=${f[0]}")
    done
}
add serde const_hex alt_u256 bytes chrono
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
add serde_json rmp_serde tikv_jemallocator
# Of the intermediate files only the objects are compared.
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps \
    -Cllvm-args=-threads=3 -Cllvm-args=-import-instr-limit="$limit" "$harness/src/main.rs"
