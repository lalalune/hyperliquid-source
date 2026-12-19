#!/bin/bash
# Offline link test: the RE-002-node115-deps-wave-requests probe built with the inferred
# node #115 profile (opt-level 3, overflow checks, thin LTO, 16 codegen units), linked by
# rustc 1.95.0's default driver (cc + bundled rust-lld). Two builds differ only in the
# Cargo release-profile strip setting; the unstripped executable is also stripped after the
# link with GNU strip, llvm-strip and the sysroot rust-objcopy. Nothing is executed.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-link}
rustc +1.95.0 -V
for s in none symbols; do
    if [ -e "$out/$s" ]; then echo "keeping existing build $out/$s"; continue; fi
    RUSTFLAGS="--remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_STRIP=$s CARGO_TARGET_DIR=$out/$s \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml" 2>&1 | tail -1
    echo "built strip=$s"
done
mkdir "$out/post"  # fails if a previous post-link step exists
strip --strip-all -o "$out/post/gnu-strip" "$out/none/release/requests"
llvm-strip --strip-all -o "$out/post/llvm-strip" "$out/none/release/requests"
sysroot=$(rustc +1.95.0 --print sysroot)
LD_LIBRARY_PATH=$sysroot/lib "$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-objcopy" --strip-all \
    "$out/none/release/requests" "$out/post/rust-objcopy"
strip --version | head -1; llvm-strip --version | head -2 | tail -1
echo "post-link strips done"
