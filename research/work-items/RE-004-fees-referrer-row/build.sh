#!/bin/bash
set -eu -o pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
h="$p/../RE-004-node115-token-info-writers/harness"
d=work/fees-referrer-row
mkdir -p "$d"
rustc +1.95.0 -Vv
for run in a b wrong; do
    root=$d/$run
    src=$p/referrer.rs
    if [ "$run" = wrong ]; then
        sed -e 's|"../RE-|"../../research/work-items/RE-|' \
            -e 's/pub n_per_bucket:/#[serde(rename = "n_per_buckeT")] pub n_per_bucket:/' "$src" >"$d/wrong.rs"
        src=$d/wrong.rs
        deps=b
    else
        deps=$run
    fi
    cargo +1.95.0 build --offline --locked -j3 --release -p token_info_bin \
        --manifest-path "$h/Cargo.toml" --target-dir "work/fees-day-pretty/$deps" >"$d/$run.log" 2>&1
    libs=work/fees-day-pretty/$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json tikv_jemallocator chrono rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    mkdir -p "$root"
    rustc +1.95.0 "${args[@]}" --crate-name user -Ccodegen-units=16 -Clto=thin \
        -Cllvm-args=-inline-threshold=200 -Csymbol-mangling-version=v0 -Cllvm-args=-inlinecold-threshold=120 \
        -Cllvm-args=-unswitch-threshold=150 -Csave-temps --out-dir "$root" "$src"
    nm -SC "$root"/user.user.*.o | grep ' T .*Referrer as serde_core.*>::serialize::'
done
rustc +1.95.0 "${args[@]}" --test "$p/referrer.rs" -o "$d/tests"
"$d/tests" --test-threads=1 tests:: | tee "$d/tests.log" | sed -e 's/; finished in .*//' -e '/^$/d'
