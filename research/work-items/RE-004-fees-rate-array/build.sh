#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-day-pretty
d=work/fees-day-pretty
# Reuse the two independently compiled locked dependency sets.
bash "$p/build.sh" >work/fees-day-array-base.log
sed -e 's/FeeRateMapSerde(pub (f64, f64, f64, f64))/FeeRateMapSerde(pub [f64; 4])/' \
    -e 's/FeeRateMapSerde((m.rates\[0\], m.rates\[1\], m.rates\[2\], m.rates\[3\]))/FeeRateMapSerde([m.rates[0], m.rates[1], m.rates[2], m.rates[3]])/' \
    "$p/daily.rs" >"$d/array.rs"
for run in a b; do
    libs="$d/$run/release/deps"
    flags=()
    for dep in serde serde_json chrono tikv_jemallocator; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        flags+=(--extern "$dep=${files[0]}")
    done
    opts=(--edition 2021 -O -Coverflow-checks=yes --crate-name daily -Ccodegen-units=16
          -L "dependency=$libs" "${flags[@]}")
    mkdir -p "$d/array-$run"
    rustc +1.95.0 "${opts[@]}" -Cllvm-args=-inline-threshold=180 -Csave-temps \
        "$d/array.rs" --out-dir "$d/array-$run"
done
sed 's/FeeRateMapSerde(\[m.rates\[0\], m.rates\[1\], m.rates\[2\], m.rates\[3\]\])/FeeRateMapSerde(m.rates)/' \
    "$d/array.rs" >"$d/copy.rs"
mkdir -p "$d/copy"
rustc +1.95.0 "${opts[@]}" -Cllvm-args=-inline-threshold=180 -Csave-temps \
    "$d/copy.rs" --out-dir "$d/copy"
for kind in array tuple; do
    src="$d/array.rs"
    if [ "$kind" = tuple ]; then src="$p/daily.rs"; fi
    mkdir -p "$d/$kind-high"
    rustc +1.95.0 "${opts[@]}" -Cllvm-args=-inline-threshold=400 -Csave-temps \
        "$src" --out-dir "$d/$kind-high"
done
rustc +1.95.0 "${opts[@]}" --test "$d/array.rs" -o "$d/test-array"
"$d/test-array" --test-threads=1
