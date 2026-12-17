#!/bin/bash
# Offline ThinLTO builds of the probe at several codegen-unit counts. Crates come from the repository by path.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/deps-operations}")
rustc +1.95.0 -Vv
CARGO_TARGET_DIR=$out/test cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
for n in ${UNITS:-2 4 8 32}; do
    [ ! -e "$out/u$n" ] || { echo "$out/u$n exists" >&2; exit 1; }
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n \
        CARGO_TARGET_DIR=$out/u$n/cgu1 cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
done
