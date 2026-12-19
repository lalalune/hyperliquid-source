#!/bin/bash
# Build the RE-002-node115-deps-wave-requests probe with the inferred node #115 profile
# (opt-level 3, overflow checks, thin LTO, 16 codegen units, strip = "symbols"), keeping the
# post-ThinLTO objects of the final link (-C save-temps) and printing the linker command
# line, so order_relink.py can relink them in controlled input orders. Offline; nothing is
# executed except rustc, cc and rust-lld.
set -euo pipefail
root=$(git rev-parse --show-toplevel); p=$root/research/work-items/RE-002-node115-deps-wave-requests
out=${OUT:-$root/work/i11391-order}
if [ -e "$out/build.log" ]; then echo "keeping existing build $out"; exit 0; fi
mkdir -p "$out"
rustc +1.95.0 -V
RUSTFLAGS="--remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_TARGET_DIR=$out/t \
    cargo +1.95.0 rustc --release --offline --locked --bin requests --manifest-path "$p/Cargo.toml" \
    -- -C save-temps --print link-args > "$out/build.log" 2>&1
tail -1 "$out/build.log"
