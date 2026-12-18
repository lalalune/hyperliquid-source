#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
d=work/fees-user-collection
mkdir -p "$d"
q=research/work-items/RE-001-node115-foundation-p07-seqmap-rmp-readers/harness
h=research/work-items/RE-002-node115-trading-state-encoders/harness
rustc +1.95.0 -Vv
cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$q/Cargo.toml" \
    --target-dir "$d/api" >"$d/api.log" 2>&1
cargo +1.95.0 build -j5 --release --offline --locked --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir work/fees-tracker-field/trade >"$d/trade.log" 2>&1
{
    sed 's/rename = "UserState"/rename = "UserState", expecting = "struct UserState"/' work/fees-user-pair/model.rs
    sed -n '4,5p;16,17p;20,47p' "$q/l/src/exch.rs"
    cat "$p/collection.rs"
} >"$d/model.rs"
sha256sum "$d/model.rs"
libs=work/fees-tracker-field/trade/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Ccodegen-units=8 -L "dependency=$d/api/release/deps")
for dep in serde_json indexmap serde tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    if test "$dep" = indexmap; then files=("$d"/api/release/deps/libindexmap-*.rlib); fi
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for run in a b only; do
    flags=(--cfg 'feature="lookups"')
    if test "$run" = only; then flags=(); fi
    mkdir -p "$d/$run"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-type rlib --crate-name model -Cembed-bitcode=yes \
        -o "$d/$run/libmodel.rlib" "$d/model.rs"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-name fee -Clto=thin -Csave-temps --out-dir "$d/$run" \
        --extern model="$d/$run/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/$run/fee" | grep FeeUserState | grep -E 'Pairs.*visit_seq::|Option<model::FeeUserState>'
done
rustc +1.95.0 "${args[@]}" --cfg 'feature="lookups"' --test "$d/model.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
