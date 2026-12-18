#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
d=work/fees-user-pair
mkdir -p "$d"
h=research/work-items/RE-004-node115-token-info-writers/harness
rustc +1.95.0 -Vv
cargo +1.95.0 build --offline --locked -j5 --release -p token_info_bin -p token_info --features chrono/alloc \
    --manifest-path "$h/Cargo.toml" --target-dir work/fees-trial-nested/deps >"$d/cargo.log" 2>&1
# Reuse the repository's address, map and defaulted rate types.
q=research/work-items/RE-008-alt-pair-contexts/harness/l/src
{
    echo '#![allow(non_snake_case)]'
    sed -n '2,81p;105,161p' "$q/lib.rs"
    sed -n '4,/^#\[cfg(test)\]/p' research/work-items/RE-004-fees-trial-reader/model.rs | sed '/^#\[cfg(test)\]/d'
    cat "$p/row.rs"
} >"$d/model.rs"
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
    nm -SC "$d/$x/fee" |grep -E 'FeeUserState|UserFeeState' | grep any_inner
done
rustc +1.95.0 "${args[@]}" --test "$d/model.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
