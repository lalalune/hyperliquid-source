#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
d=work/fees-tracker-field
h=$p/../RE-002-node115-trading-state-encoders/harness
mkdir -p "$d"
rustc +1.95.0 -Vv
cargo +1.95.0 build --release -j4 --locked --offline --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir "$d/trade" >"$d/dependencies.log" 2>&1
libs=$d/trade/release/deps
flags=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
for dep in serde tikv_jemallocator rmp_serde trading_state_encoders; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    flags+=(--extern "$dep=${files[0]}")
done
for run in a b; do
    mkdir -p "$d/$run"
    rustc +1.95.0 "${flags[@]}" --crate-name user -Ccodegen-units=4 -Clto=thin \
        -Csymbol-mangling-version=v0 -Cllvm-args=-inline-threshold=100 -Csave-temps \
        --out-dir "$d/$run" "$p/field.rs"
    nm -SC "$d/$run"/user.user.*.rcgu.o | grep ' t user::encode$'
done
rustc +1.95.0 "${flags[@]}" --test "$p/field.rs" -o "$d/tests"
"$d/tests" --test-threads=1 tests:: | sed -e 's/; finished in .*//' -e '/^$/d'
# Shorten only the auxiliary key set. The FeeTracker model stays the same.
sed -e '/c.serialize_field("changes_4"/,/c.serialize_field("secondary_00005_millis"/d' \
    "$p/field.rs" >"$d/fewer.rs"
mkdir -p "$d/fewer"
rustc +1.95.0 "${flags[@]}" --crate-name user -Ccodegen-units=4 -Clto=thin \
    -Csymbol-mangling-version=v0 -Cllvm-args=-inline-threshold=100 -Csave-temps \
    --out-dir "$d/fewer" "$d/fewer.rs"
nm -SC "$d/fewer"/user.user.*.rcgu.o | grep ' t user::encode$'
