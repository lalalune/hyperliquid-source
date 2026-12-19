#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=work/fees-user-result
mkdir -p "$out"
q=research/work-items/RE-001-node115-foundation-p07-seqmap-rmp-readers/harness
h=research/work-items/RE-002-node115-trading-state-encoders/harness
rustc +1.95.0 -Vv
from=$PWD/src/node115-risk-spot-hold-reserve/vendor
to=/home/ubuntu/hl/code_Mainnet/z_vendor
RUSTFLAGS="--remap-path-prefix=$from=$to" cargo +1.95.0 build -j2 --offline --locked --release \
    --manifest-path "$q/Cargo.toml" --target-dir "$out/api" -p alt_state_decode --lib >"$out/api.log" 2>&1
cargo +1.95.0 build -j2 --offline --locked --release --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir work/fees-tracker-field/trade >"$out/trade.log" 2>&1
{
    sed '/^#\[cfg(test)\]/,$d;s/^struct L1Map/pub struct L1Map/' research/work-items/RE-004-fees-schedule-drop/model.rs
    sed 's/^struct FeeUserState/pub struct FeeUserState/' research/work-items/RE-004-fees-tracker-drop/tracker.rs
    cat "$p/roots.rs"
} >"$out/model.rs"
sha256sum "$out/model.rs"
(cd "$p" && sha256sum roots.rs entry.rs)
libs=work/fees-tracker-field/trade/release/deps
api=$out/api/release/deps
for run in a b control; do
    d=$out/$run
    mkdir -p "$d"
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -L "dependency=$api"
          -Cllvm-args=-threads=2 -Csymbol-mangling-version=v0 -Ccodegen-units=8 -Cllvm-args=-import-instr-limit=100)
    for dep in chrono tikv_jemallocator indexmap rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        if test "$dep" = indexmap && test "$run" != control; then files=("$api/lib$dep-"*.rlib); fi
        test "${#files[@]}" = 1 && test -f "${files[0]}"
        args+=(--extern "$dep=${files[0]}")
    done
    rustc +1.95.0 "${args[@]}" -Cembed-bitcode=yes --crate-type rlib --crate-name model -o "$d/libmodel.rlib" "$out/model.rs"
    rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps --crate-name fee --out-dir "$d" \
        --extern model="$d/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/fee" | grep 'Result<.*FeeUserState' | cut -c18-
    if test "$run" = a; then
        rustc +1.95.0 "${args[@]}" --test "$out/model.rs" -o "$out/tests"
        "$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
    fi
done
