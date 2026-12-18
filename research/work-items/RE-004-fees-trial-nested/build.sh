#!/bin/bash
set -euo pipefail
p=research/work-items/RE-004-fees-trial-reader
d=work/fees-trial-nested
mkdir -p "$d"
h=research/work-items/RE-004-node115-token-info-writers/harness
rustc +1.95.0 -Vv
for x in plain a b; do
    cache=$d/deps
    features=(--features chrono/alloc)
    if [ "$x" = plain ]; then
        cache=work/fees-day-pretty/a
        features=()
    fi
    cargo +1.95.0 build --offline --locked -j5 --release -p token_info_bin -p token_info "${features[@]}" \
        --manifest-path "$h/Cargo.toml" --target-dir "$cache" >"$d/$x.log" 2>&1
    libs=$cache/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs"
          -Csymbol-mangling-version=v0 -Ccodegen-units=16)
    for dep in serde tikv_jemallocator chrono rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    mkdir -p "$d/$x"
    rustc +1.95.0 "${args[@]}" --crate-type rlib --crate-name model -Cembed-bitcode=yes -o "$d/$x/libmodel.rlib" "$p/model.rs"
    rustc +1.95.0 "${args[@]}" --crate-name fee -Clto=thin -Csave-temps --out-dir "$d/$x" --extern model="$d/$x/libmodel.rlib" "$p/entry.rs"
    nm -SC "$d/$x/fee" |grep 'FeeTrial'|grep -E 'any_num|any_inner'
done
rustc +1.95.0 "${args[@]}" --test "$p/model.rs" -o "$d/tests"
"$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
