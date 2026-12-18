#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-user-sequence
d=work/fees-user-sequence
mkdir -p "$d"
rustc +1.95.0 -Vv
sed 's/"a map"/"a map or a sequence of tuples"/' work/fees-user-outer/model.rs >"$d/model.rs"
cat "$p/context.rs" >>"$d/model.rs"
sha256sum "$d/model.rs"
for x in a b; do
    libs=work/fees-trial-nested/deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
          -Csymbol-mangling-version=v0 -Ccodegen-units=16)
    for dep in serde tikv_jemallocator chrono rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    mkdir -p "$d/$x"
    rustc +1.95.0 "${args[@]}" --crate-type rlib --crate-name model -Cembed-bitcode=yes -o "$d/$x/libmodel.rlib" "$d/model.rs"
    rustc +1.95.0 "${args[@]}" --crate-name fee -Clto=thin -Csave-temps --out-dir "$d/$x" --extern model="$d/$x/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/$x/fee" |grep -E 'FeeUserState|UserFeeState' | grep 'visit_seq' | grep SeqDeserializer
done
rustc +1.95.0 "${args[@]}" --test "$d/model.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
