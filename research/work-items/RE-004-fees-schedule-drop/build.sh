#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
libs=work/fees-tracker-field/trade/release/deps
out=work/fees-schedule-drop65
mkdir -p "$out"
h=research/work-items/RE-002-node115-trading-state-encoders/harness
cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir work/fees-tracker-field/trade >"$out/trade.log" 2>&1
rustc +1.95.0 -Vv
(cd "$p" && sha256sum model.rs entry.rs)
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Cllvm-args=-threads=3 -Csymbol-mangling-version=v0)
for dep in chrono tikv_jemallocator; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for run in a b control; do
    d=$out/$run
    n=8
    flags=(-Cllvm-args=-import-instr-limit=65)
    if test "$run" = control; then n=4; flags=(); fi
    mkdir -p "$d"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Ccodegen-units=$n -Cembed-bitcode=yes --crate-type rlib \
        --crate-name model -o "$d/libmodel.rlib" "$p/model.rs"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Ccodegen-units=$n -Clto=thin -Csave-temps --crate-name fee \
        --out-dir "$d" --extern model="$d/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/fee" | grep -E 'drop_in_place::<model::FeeSchedule>|Referrer' | cut -c18-
done
rustc +1.95.0 "${args[@]}" --test "$p/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
