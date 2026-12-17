#!/bin/bash
# Offline ThinLTO builds at four codegen-unit counts, and the published std and glibc objects.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/std-env-process}")
rustc +1.95.0 -Vv
for n in 16 1 2 3; do
    rm -rf "$out/cgu$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/cgu$n cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
done
rm -rf "$out/published"; mkdir -p "$out/published/std" "$out/published/libc"
cd "$out/published/std" && ar x "$(rustc +1.95.0 --print sysroot)"/lib/rustlib/x86_64-unknown-linux-gnu/lib/libstd-*.rlib
cd "$out/published/libc" && ar x /usr/lib/x86_64-linux-gnu/libc_nonshared.a
sha256sum /usr/lib/x86_64-linux-gnu/libc_nonshared.a
