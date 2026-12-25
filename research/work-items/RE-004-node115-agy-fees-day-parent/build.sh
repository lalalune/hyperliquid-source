#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-node115-agy-fees-day-parent
d=work/agy-fees-day-parent
h=research/work-items/RE-004-node115-token-info-writers/harness
mkdir -p "$d"
for run in a b neg; do
    root="$d/$run"
    src="$p/daily.rs"
    if [ "$run" = neg ]; then
        src=research/work-items/RE-004-node115-fees-day-rates/daily.rs
        libs="$d/b/release/deps"
    else
        cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --offline --locked -j4 --release \
            -p token_info_bin --target-dir "$root" >"$d/$run.log" 2>&1
        libs="$root/release/deps"
    fi
    flags=()
    for dep in serde serde_json chrono tikv_jemallocator; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        flags+=(--extern "$dep=${files[0]}")
    done
    rm -rf "$root/out"
    mkdir -p "$root/out"
    rustc +1.95.0 --edition 2021 -O -Coverflow-checks=yes --crate-name daily -Ccodegen-units=16 \
        -Clto=thin -Csave-temps -L "dependency=$libs" "${flags[@]}" "$src" --out-dir "$root/out"
    nm -SC "$root/out/daily" | grep -E "DayRates|DayParent|serialize_rates" | sed "s/^/$run /"
done
libs="$d/b/release/deps"
rustc +1.95.0 --edition 2021 --test -O -Coverflow-checks=yes -L "dependency=$libs" "${flags[@]}" \
    "$p/daily.rs" -o "$d/tests"
"$d/tests" --test-threads=1
