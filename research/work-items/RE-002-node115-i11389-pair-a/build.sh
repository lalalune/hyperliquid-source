#!/bin/bash
set -euo pipefail
p=research/work-items/RE-002-node115-i11389-pair-a
w=$PWD/work/i11389-pair-a
mkdir -p "$w"
export TMPDIR="$w" CARGO_TARGET_DIR="$w/target" CARGO_INCREMENTAL=0
export JEMALLOC_OVERRIDE="${JEMALLOC_OVERRIDE:-/usr/lib/libjemalloc.so}"
test -f "$JEMALLOC_OVERRIDE"
deps="$CARGO_TARGET_DIR/release/deps"
cargo +1.95.0 rustc --release --locked --offline -j1 --manifest-path "$p/Cargo.toml" \
    --bin h2_probe -- -Csave-temps -Ccodegen-units=10
# Cargo may retain files for older, differently configured probes. Restrict
# the search to the objects of the executable it has just selected.
bin=$(find "$deps" -maxdepth 1 -samefile "$CARGO_TARGET_DIR/release/h2_probe" -print)
test -f "$bin"
inputs=("$bin".h2_probe.*-cgu.07.rcgu.thin-lto-after-import.bc)
test "${#inputs[@]}" = 1
test -f "${inputs[0]}"
sha256sum "${inputs[0]}"
for n in 60 100 0; do
    opt -passes='thinlto<O3>' -inline-cold-callsite-threshold="$n" "${inputs[0]}" -o "$w/f$n.bc"
    llc -O3 -relocation-model=pic -x86-relax-relocations=false -function-sections \
        -filetype=obj "$w/f$n.bc" -o "$w/f$n.o"
done
