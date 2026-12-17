#!/bin/bash
# Offline ThinLTO builds at two codegen-unit counts; crates come from the repository's vendored tree.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/deps-newtypes}")
cfg=(--config 'source.crates-io.replace-with="vendored"' --config "source.vendored.directory=\"$root/src/node-runtime/vendor\"")
run() { cargo +1.95.0 "${cfg[@]}" "$@" --offline --locked --manifest-path "$p/Cargo.toml"; }
rustc +1.95.0 -Vv
CARGO_TARGET_DIR=$out/test run test
for n in 16 1; do
    rm -rf "$out/cgu$n"
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/cgu$n run build --release
done
