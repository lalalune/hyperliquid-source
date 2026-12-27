#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-004-node115-token-info-writers/harness
d=work/fees-perp-byte-state-115
mkdir -p "$d"
rustc +1.95.0 -Vv
for run in a b optional_time; do
    out=$d/obj-$run
    mkdir -p "$out"
    deps=$run
    extra=()
    if [ "$run" = optional_time ]; then
        deps=b
        extra=(--cfg optional_time)
    else
        RUSTFLAGS="--remap-path-prefix=$PWD/src/node-runtime/vendor/serde_core-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core" \
        cargo +1.95.0 build --offline --locked -j1 --release -p token_info_bin \
            --manifest-path "$h/Cargo.toml" --target-dir "$d/libs-$deps" >"$d/$run.log" 2>&1
    fi
    libs=$d/libs-$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Ccodegen-units=13
          --crate-name user -Csymbol-mangling-version=v0)
    for dep in serde chrono tikv_jemallocator rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    rustc +1.95.0 "${args[@]}" "${extra[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=1 -Cllvm-args=-inline-threshold=250 \
        -Cllvm-args=-inlinecold-threshold=120 -Cllvm-args=-unswitch-threshold=150 \
        --out-dir "$out" "$p/state.rs"
    echo "$run"
    nm -SC "$out"/user.user.*.o | grep ' [tT] .*PerpUserState.*visit_seq.*SeqDeserializer'
    if [ "$run" = b ]; then
        rustc +1.95.0 "${args[@]}" --test "$p/state.rs" -o "$d/tests"
        "$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
    fi
done
