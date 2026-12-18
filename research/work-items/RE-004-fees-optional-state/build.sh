#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-optional-state
d=work/fees-optional-state
h=research/work-items/RE-004-node115-token-info-writers/harness
mkdir -p "$d"
rustc +1.95.0 -Vv
for run in a b wrong; do
    deps=work/fees-day-pretty/$run
    if [ "$run" = wrong ]; then deps=work/fees-day-pretty/b; fi
    cargo +1.95.0 build --offline --locked -j3 --release -p token_info_bin \
        --manifest-path "$h/Cargo.toml" --target-dir "$deps" >"$d/$run.log" 2>&1
    libs=$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json tikv_jemallocator chrono rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    src=$p/state.rs
    if [ "$run" = wrong ]; then
        sed '/pub s: f64,/i\    #[serde(rename = "S")]' "$src" >"$d/wrong.rs"
        src=$d/wrong.rs
    fi
    if [ "$run" != wrong ]; then
        mkdir -p "$d/io-$run"
        rustc +1.95.0 "${args[@]}" --crate-name fee -Ccodegen-units=16 -Clto=thin \
            -Csymbol-mangling-version=v0 -Csave-temps --out-dir "$d/io-$run" --cfg io_context "$src"
        nm -SC "$d/io-$run"/fee.fee.*.o | grep ' [Tt] .*UserFeeState'
    fi
    mkdir -p "$d/$run"
    rustc +1.95.0 "${args[@]}" --crate-name fee -Ccodegen-units=16 -Clto=thin \
        -Csymbol-mangling-version=v0 -Csave-temps --out-dir "$d/$run" "$src"
    nm -SC "$d/$run"/fee.fee.*.o | grep ' [Tt] .*UserFeeState'
done
# Same successful four-lane inputs, different Expected vtable.
mkdir -p "$d/tuple"
sed -e 's/FeeRateMapSerde(pub \[f64; 4\])/FeeRateMapSerde(pub (f64, f64, f64, f64))/' \
    -e 's/let \[a, b, c, d\] = x.0;/let (a, b, c, d) = x.0;/' "$p/state.rs" >"$d/tuple.rs"
rustc +1.95.0 "${args[@]}" --crate-name fee -Ccodegen-units=16 -Clto=thin \
    -Csymbol-mangling-version=v0 -Csave-temps --out-dir "$d/tuple" "$d/tuple.rs"
rustc +1.95.0 "${args[@]}" --test "$p/state.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
