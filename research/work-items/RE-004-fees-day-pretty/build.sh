#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-day-pretty
d=work/fees-day-pretty
h=research/work-items/RE-004-node115-token-info-writers/harness
mkdir -p "$d"
for run in a b; do
    root="$d/$run"
    cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --offline --locked -j3 --release \
        -p token_info_bin --target-dir "$root" >"$d/$run.log" 2>&1
    libs="$root/release/deps"
    flags=()
    for dep in serde serde_json chrono tikv_jemallocator; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        flags+=(--extern "$dep=${files[0]}")
    done
    opts=(--edition 2021 -O -Coverflow-checks=yes --crate-name daily -Ccodegen-units=16
        -Cllvm-args=-inline-threshold=250 -Cllvm-args=-inlinecold-threshold=120
        -Clto=thin -L "dependency=$libs" "${flags[@]}")
    rustc +1.95.0 "${opts[@]}" -Csave-temps "$p/daily.rs" --out-dir "$root"
    nm -SC "$root/daily" | grep -E 'DayRates|DayParent|serialize_entry|serialize_rates'
done
rustc +1.95.0 --edition 2021 --test -O -Coverflow-checks=yes -L "dependency=$libs" \
    "${flags[@]}" "$p/daily.rs" -o "$d/tests"
"$d/tests" --test-threads=1
