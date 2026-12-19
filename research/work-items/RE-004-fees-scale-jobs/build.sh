#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-scale-search
d=work/fees-scale-jobs
base=src/node115-risk-deficit-collect
mkdir -p "$d"
rustc +1.95.0 -Vv
sha256sum "$p/probe.rs" "$base"/Cargo.{toml,lock}
cargo +1.95.0 build --locked --offline --release -j3 --manifest-path "$base/Cargo.toml" --target-dir "$d/deps" >"$d/cargo.log" 2>&1
base=research/work-items/RE-002-node115-rayon-bridge-jobs
sha256sum "$base"/Cargo.{toml,lock}
cargo +1.95.0 build --locked --offline --release -j3 --manifest-path "$base/Cargo.toml" --target-dir "$d/v5" --package rayon >"$d/v5.log" 2>&1
libs=$d/v5/release/deps
args=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$libs"
      -Csymbol-mangling-version=v0 -Csave-temps -Clto=thin -Cllvm-args=-threads=4
      -Crelocation-model=pie -Ccodegen-units=32 --crate-type staticlib --emit=link)
for run in first second control newer; do
    mkdir -p "$d/$run"
    limit=200
    if test "$run" = control; then limit=40; fi
    rayon=("$libs"/librayon-*.rlib)
    if test "$run" = newer; then rayon=("$d"/deps/release/deps/librayon-*.rlib); fi
    jem=("$d"/deps/release/deps/libtikv_jemallocator-*.rlib)
    test "${#jem[@]}" = 1 && test "${#rayon[@]}" = 1 || exit 1
    echo "$run import $limit"
    rustc +1.95.0 "${args[@]}" -Cllvm-args=-import-instr-limit=$limit \
        --extern "rayon=${rayon[0]}" --extern "tikv_jemallocator=${jem[0]}" \
        -L "dependency=$d/deps/release/deps" --out-dir "$d/$run" "$p/probe.rs"
    nm -S "$d/$run"/probe.probe.*.rcgu.o | grep -E ' [tT] _R.*10rayon_core4join12join_context' | cut -c1-81 | sort
done
