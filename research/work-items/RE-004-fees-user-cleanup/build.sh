#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
d=work/fees-tracker-field
h=$PWD/research/work-items/RE-002-node115-trading-state-encoders/harness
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
for run in a b old; do
    mkdir -p "$d/drop-$run"
    cfg=()
    if test "$run" = old; then cfg=(--cfg old_encoder); fi
    rustc +1.95.0 "${flags[@]}" "${cfg[@]}" --crate-name user -Ccodegen-units=16 -Clto=thin \
        -Csymbol-mangling-version=v0 -Csave-temps --out-dir "$d/drop-$run" "$p/drop.rs"
    nm -SC "$d/drop-$run"/user.user.*.rcgu.o | grep 'drop_in_place.*Result<(trading_state_encoders::User'
done
rustc +1.95.0 "${flags[@]}" --test "$p/drop.rs" -o "$d/drop-tests"
"$d/drop-tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
