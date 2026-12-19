#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-user-collection
d=work/fees-user-collection
out=work/fees-user-insertion
mkdir -p "$out"
rustc +1.95.0 -Vv
sha256sum "$d/model.rs" "$p/entry.rs"
libs=work/fees-tracker-field/trade/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Ccodegen-units=16 -L "dependency=$d/api/release/deps")
for dep in serde_json indexmap serde tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    if test "$dep" = indexmap; then files=("$d"/api/release/deps/libindexmap-*.rlib); fi
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for run in a b control; do
    flags=(--cfg 'feature="lookups"')
    if test "$run" != control; then flags+=(--cfg 'feature="value-drops"'); fi
    mkdir -p "$out/$run"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-type rlib --crate-name model -Cembed-bitcode=yes \
        -o "$out/$run/libmodel.rlib" "$d/model.rs"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" --crate-name fee -Clto=thin -Csave-temps --out-dir "$out/$run" \
        --extern model="$out/$run/libmodel.rlib" "$p/entry.rs"
    nm -SC "$out/$run/fee" | grep FeeUserState | grep -E 'Pairs.*visit_seq::|IndexMapCore.*insert_full'
done
rustc +1.95.0 "${args[@]}" --cfg 'feature="lookups"' --cfg 'feature="value-drops"' --test "$d/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
