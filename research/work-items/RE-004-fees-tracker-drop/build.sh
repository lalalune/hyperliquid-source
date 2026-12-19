#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=work/fees-tracker-drop
base=research/work-items/RE-004-fees-schedule-drop
mkdir -p "$out"
rustc +1.95.0 -Vv
q=research/work-items/RE-001-node115-foundation-p07-seqmap-rmp-readers/harness
h=research/work-items/RE-002-node115-trading-state-encoders/harness
cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$q/Cargo.toml" \
    --target-dir work/fees-user-collection/api >"$out/api.log" 2>&1
cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir work/fees-tracker-field/trade >"$out/trade.log" 2>&1
{
    sed '/^#\[cfg(test)\]/,$d;s/^struct L1Map/pub struct L1Map/' "$base/model.rs"
    cat "$p/tracker.rs"
} >"$out/model.rs"
sha256sum "$out/model.rs"
(cd "$p" && sha256sum tracker.rs entry.rs)
libs=work/fees-tracker-field/trade/release/deps
api=work/fees-user-collection/api/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -L "dependency=$api"
      -Cllvm-args=-threads=3 -Csymbol-mangling-version=v0 -Ccodegen-units=8)
for dep in chrono tikv_jemallocator indexmap; do
    files=("$libs/lib$dep-"*.rlib)
    if test "$dep" = indexmap; then files=("$api/lib$dep-"*.rlib); fi
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for run in a b control; do
    d=$out/$run
    limit=100
    if test "$run" = control; then limit=65; fi
    flags=(-Cllvm-args=-import-instr-limit=$limit)
    mkdir -p "$d"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Cembed-bitcode=yes --crate-type rlib \
        --crate-name model -o "$d/libmodel.rlib" "$out/model.rs"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Clto=thin -Csave-temps --crate-name fee \
        --out-dir "$d" --extern model="$d/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/fee" | grep 'drop_in_place::<model::FeeTracker>' | cut -c18-
done
rustc +1.95.0 "${args[@]}" --test "$out/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
