#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
mkdir -p "$out"
lib=research/work-items/RE-001-node115-foundation-blocking
reader=research/work-items/RE-012-node115-file-mod-time-tracker/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$lib/Cargo.toml" --target-dir "$out/tokio"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$reader/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$out/reader"
t=$out/tokio/release/deps
r=$out/reader/release/deps
args=()
for n in tikv_jemallocator base; do
    libs=("$r"/lib"$n"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$n=${libs[0]}")
done
tokio=("$t"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
for mode in file wrong dns; do
    units=4
    if test "$mode" = dns; then units=2; fi
    mkdir -p "$out/$mode"
    rustc +1.95.0 --crate-name poll --edition=2024 -Copt-level=3 -Ccodegen-units="$units" \
        --cfg "$mode" -Cllvm-args=-inline-cold-callsite-threshold=60 -Coverflow-checks=yes \
        -Csave-temps -Clto=thin --out-dir "$out/$mode" -L "dependency=$t" -L "dependency=$r" \
        --extern "tokio=${tokio[0]}" "${args[@]}" "$p/probe.rs"
done
mkdir -p "$out/worker"
rustc +1.95.0 --crate-name poll --edition=2024 -Copt-level=3 -Ccodegen-units=4 \
    -Cllvm-args=-inline-cold-callsite-threshold=60 -Coverflow-checks=yes \
    -Csave-temps -Clto=thin --out-dir "$out/worker" -L "dependency=$t" -L "dependency=$r" \
    --extern "tokio=${tokio[0]}" "${args[@]}" "$p/future.rs"
