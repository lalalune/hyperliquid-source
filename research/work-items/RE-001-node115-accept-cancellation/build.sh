#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
deps=$2
lib=research/work-items/RE-001-node115-foundation-blocking
reader=research/work-items/RE-012-node115-file-mod-time-tracker/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$lib/Cargo.toml" --target-dir "$deps/tokio"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j2 \
    --manifest-path "$reader/Cargo.toml" --features serde_json/unbounded_depth --target-dir "$deps/reader"
t=$deps/tokio/release/deps
r=$deps/reader/release/deps
tokio=("$t"/libtokio-*.rlib)
anyhow=("$r"/libanyhow-*.rlib)
test "${#tokio[@]}" = 1
test "${#anyhow[@]}" = 1
for mode in local gossip default low; do
    opts=(-Cllvm-args=-import-instr-limit=5)
    case $mode in
        gossip) opts+=(--cfg gossip) ;;
        default) opts=() ;;
        low) opts=(-Cllvm-args=-import-instr-limit=4) ;;
    esac
    mkdir -p "$out/$mode"
    rustc +1.95.0 --crate-name "$mode" --edition=2024 -O -Coverflow-checks=yes \
        -Ccodegen-units=4 -Clto=thin -Csave-temps "${opts[@]}" --out-dir "$out/$mode" \
        -L "dependency=$t" -L "dependency=$r" --extern "tokio=${tokio[0]}" \
        --extern "anyhow=${anyhow[0]}" "$p/probe.rs"
done
for layout in normal short; do
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=1 \
        --crate-type=staticlib --emit=obj --cfg "$layout" -L "dependency=$t" \
        --extern "tokio=${tokio[0]}" "$p/rpc.rs" -o "$out/$layout.o"
done
