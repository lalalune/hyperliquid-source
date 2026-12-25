#!/usr/bin/env bash
# Run from the repository root. Each run has its own Cargo home and target.
set -euo pipefail
p=research/work-items/RE-001-node115-i3929-pair-b
w="$PWD/work/i3929-pair-b"
mkdir -p "$w"
export TMPDIR="$w" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
for n in a b; do
    export CARGO_HOME="$w/$n/home" CARGO_TARGET_DIR="$w/$n/target"
    mkdir -p "$CARGO_HOME"
    cargo build --quiet --locked --offline -j1 --features node-json \
        --manifest-path src/global-constants/Cargo.toml
    d="$CARGO_TARGET_DIR/debug/deps"
    args=()
    for lib in global_constants serde; do
        file=("$d"/lib"$lib"-*.rlib)
        test "${#file[@]}" = 1
        args+=(--extern "$lib=${file[0]}")
    done
    rustc --edition=2021 --crate-type=lib --emit=obj --crate-name chain_probe \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -L "dependency=$d" \
        "${args[@]}" "$p/probe.rs" -o "$w/$n/probe.o"
    sha256sum "work/i3929-pair-b/$n/probe.o"
done
cmp "$w/a/probe.o" "$w/b/probe.o"
