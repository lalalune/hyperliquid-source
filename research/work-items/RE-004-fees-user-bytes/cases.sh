#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-user-bytes
out=work/fees-user-bytes
mkdir -p "$out"
cat work/fees-user-collection/model.rs "$p/cases.rs" > "$out/cases.rs"
rustc +1.95.0 -Vv
sha256sum "$out/cases.rs" work/fees-user-collection/model.rs
libs=work/fees-tracker-field/trade/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Ccodegen-units=16 -L "dependency=work/fees-user-collection/api/release/deps")
for dep in serde_json indexmap serde tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    if test "$dep" = indexmap; then files=(work/fees-user-collection/api/release/deps/libindexmap-*.rlib); fi
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
rustc +1.95.0 "${args[@]}" --cfg 'feature="lookups"' --cfg 'feature="value-drops"' --test "$out/cases.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
