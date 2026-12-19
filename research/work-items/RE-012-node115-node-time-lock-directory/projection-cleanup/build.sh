#!/usr/bin/env bash
# Recompile every saved base codegen unit from the projections build.
set -euo pipefail
out=$(realpath "$1")
mkdir -p "$out/post/all"
lld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
cd "$out/target/release/deps"
for obj in hl-*.base-*.rcgu.o; do
    bc="${obj%.o}.thin-lto-after-pm.bc"
    "$lld" -flavor gnu -r --lto-O3 \
        '--lto-newpm-passes=function(loop(loop-rotate),instcombine,simplifycfg)' \
        -mllvm=-trap-unreachable -mllvm=-no-trap-after-noreturn \
        -mllvm=-x86-relax-relocations=false "$bc" \
        --lto-obj-path="$out/post/all/$obj" -o "$out/post/all/$obj.partial"
done
