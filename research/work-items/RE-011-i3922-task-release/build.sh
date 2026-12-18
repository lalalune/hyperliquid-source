#!/bin/bash
# Separate ThinLTO link for each callback family, never run the binaries.
set -euo pipefail
out=$1
p=research/work-items/RE-011-i3922-simulation-spawn
tokio=research/work-items/RE-001-node115-foundation-blocking
export CARGO_BUILD_JOBS=3
src=$(cargo +1.95.0 metadata --format-version=1 --manifest-path "$tokio/Cargo.toml" --offline --locked |
    python3 -c 'import json,sys,os
p,=[p for p in json.load(sys.stdin)["packages"] if p["name"]=="tokio" and p["version"]=="1.53.1"]
print(os.path.dirname(p["manifest_path"]))')
RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/tokio" \
    cargo +1.95.0 build --manifest-path "$tokio/Cargo.toml" --release --offline --locked --target-dir "$out/remap"
t=$out/remap/release/deps
j=$out/alloc/release/deps
for family in call estimate call-read estimate-read range control probe; do
    args=(-Cllvm-args=-inline-cold-callsite-threshold=63 -Cllvm-args=-inline-memaccess-cost=6)
    src=$p/$family.rs
    if [[ $family == call* || $family == estimate* ]]; then
        src=$(dirname "$0")/output.rs
        args+=(--cfg "${family%-read}")
        if [[ $family == *-read ]]; then
            args+=(-Cllvm-args=-inline-threshold=400)
        fi
    fi
    if [[ $family == control ]]; then
        src=$p/probe.rs
        args=(-Cllvm-args=-inline-cold-callsite-threshold=45)
    fi
    mkdir -p "$out/release17/$family"
    rustc +1.95.0 --edition=2021 --crate-name=probe -O -C overflow-checks=yes \
        -C codegen-units=1 -C symbol-mangling-version=v0 -Clto=thin -Csave-temps \
        "${args[@]}" -L dependency="$t" \
        --extern tokio="$(echo "$t"/libtokio-*.rlib)" -L dependency="$j" \
        --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --out-dir "$out/release17/$family" "$src"
done
