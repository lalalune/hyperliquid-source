#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=work/fees-referrer-map-result
mkdir -p "$out"
h=research/work-items/RE-004-node115-token-info-writers/harness
rustc +1.95.0 -Vv
cargo +1.95.0 build --offline --locked -j1 --release -p token_info_bin -p token_info --features chrono/alloc \
    --manifest-path "$h/Cargo.toml" --target-dir work/fees-trial-nested/deps >"$out/cargo.log" 2>&1
{
    sed -e 's/^struct L1Map/pub struct L1Map/' -e '/^#\[cfg(test)\]/,$d' research/work-items/RE-004-fees-schedule-drop/model.rs
    sed '/^#\[cfg(test)\]/,$d' research/work-items/RE-004-fees-referrer-results/roots.rs
    cat "$p/roots.rs"
} >"$out/model.rs"
sha256sum "$out/model.rs"
(cd "$p" && sha256sum roots.rs entry.rs)
libs=work/fees-trial-nested/deps/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Cllvm-args=-threads=1
      -Csymbol-mangling-version=v0 -Ccodegen-units=16 -Cllvm-args=-import-instr-limit=100)
for dep in chrono tikv_jemallocator serde_json rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}"
    args+=(--extern "$dep=${files[0]}")
done
for run in a b; do
    for profile in retained omitted; do
        flags=(--cfg keep_io)
        if test "$profile" = retained; then flags+=(--cfg consumers); fi
        d=$out/$run/$profile
        mkdir -p "$d"
        rustc +1.95.0 "${args[@]}" "${flags[@]}" -Cembed-bitcode=yes --crate-type rlib \
            --crate-name model -o "$d/libmodel.rlib" "$out/model.rs"
        rustc +1.95.0 "${args[@]}" "${flags[@]}" -Clto=thin -Csave-temps --crate-name fee \
            --out-dir "$d" --extern model="$d/libmodel.rlib" "$p/entry.rs"
        echo "$run $profile"
        nm -SC "$d/fee" | grep 'drop_in_place::<core::result::Result<.*Referrer' | cut -c18-
    done
done
rustc +1.95.0 "${args[@]}" --cfg keep_io --cfg consumers --test "$out/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
