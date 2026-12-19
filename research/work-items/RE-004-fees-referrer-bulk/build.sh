#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
libs=work/fees-tracker-field/trade/release/deps
out=work/fees-referrer-bulk
mkdir -p "$out"
h=research/work-items/RE-002-node115-trading-state-encoders/harness
cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir work/fees-tracker-field/trade >"$out/trade.log" 2>&1
rustc +1.95.0 -Vv
{
    sed '/^#\[cfg(test)\]/,$d' research/work-items/RE-004-fees-schedule-drop/model.rs
    cat "$p/load.rs"
} > "$out/model.rs"
sha256sum "$out/model.rs"
(cd "$p" && sha256sum load.rs entry.rs)
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Cllvm-args=-threads=3 -Csymbol-mangling-version=v0)
for dep in chrono tikv_jemallocator; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for run in a b; do
    for profile in bulk cleanup; do
        n=16
        limit=40
        if test "$profile" = cleanup; then n=8; limit=100; fi
        d=$out/$run/$profile
        mkdir -p "$d"
        flags=(-Cllvm-args=-import-instr-limit=$limit -Ccodegen-units=$n)
        rustc +1.95.0 "${args[@]}" "${flags[@]}" -Cembed-bitcode=yes --crate-type rlib \
            --crate-name model -o "$d/libmodel.rlib" "$out/model.rs"
        rustc +1.95.0 "${args[@]}" "${flags[@]}" -Clto=thin -Csave-temps --crate-name fee \
            --out-dir "$d" --extern model="$d/libmodel.rlib" "$p/entry.rs"
        echo "$run $profile"
        nm -SC "$d/fee" | grep -E 'DedupSortedIter|IntoIter<.*Referrer.*ops::drop::Drop>::drop' | cut -c18-
    done
done
rustc +1.95.0 "${args[@]}" --test "$out/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
