#!/bin/bash
# Offline ThinLTO builds of the probe at several codegen-unit counts.
set -euo pipefail
here=$(realpath "$(dirname "$0")"); root=$(realpath "$here/../../.."); p=$root/research/work-items/RE-002-node115-deps-wave-deployments; out=$(realpath -m "${1:-$root/work/deps-annotation}")
rustc +1.95.0 -Vv
CARGO_TARGET_DIR=$out/test cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
for n in ${UNITS:-16 8 2}; do
    [ ! -e "$out/u$n" ] || { echo "$out/u$n exists" >&2; exit 1; }
    features=(); [ "$n" = "${n%s}" ] || features=(--features shared)
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${n%s} \
        CARGO_TARGET_DIR=$out/u$n/cgu1 cargo +1.95.0 build --release --offline --locked "${features[@]}" --manifest-path "$p/Cargo.toml"
done
