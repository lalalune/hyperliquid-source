#!/usr/bin/env bash
# RE-005 #3912. build.sh OUT DEPS [plain]: one ThinLTO build of the RE-010 Action readers with 5 codegen units, run from
# the repository root. DEPS is the target directory of the locked RE-010 harness build (made here when it is absent).
# "plain" leaves out the push_prices function, this packet's only change.
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?dependency directory under work}
kind=${3:-push}
test ! -e "$out"
harness=research/work-items/RE-010-alt-action-deserializers/harness
if [[ ! -d $deps ]]; then
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 4 --target-dir "$deps" \
        --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$harness/Cargo.toml" --bin alt-action-harness
fi
mkdir -p "$out"
cp -r src/node115-alt-trading-action-deserialize/src "$out/"
if [[ $kind != plain ]]; then
    cat >> "$out/src/lib.rs" <<'RS'

/// Build device: a second user of the price rows in this crate.
pub fn push_prices(rows: &mut Vec<payloads::SetGlobalOracleKindMap>, row: payloads::SetGlobalOracleKindMap) {
    rows.push(row);
}
RS
fi
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --cap-lints allow --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps"
     -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=5)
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
rustc +1.95.0 "${cfg[@]}" --crate-name alt_action_harness --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps \
    -Cllvm-args=-threads=3 -Cllvm-args=-import-instr-limit=100 "$harness/src/main.rs"
