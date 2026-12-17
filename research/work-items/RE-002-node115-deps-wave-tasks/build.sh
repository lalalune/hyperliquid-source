#!/bin/bash
# Offline ThinLTO builds: two future styles, tokio split into different codegen-unit counts. Crates come from the repository by path.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/deps-tasks}")
run() { cargo +1.95.0 "$@" --offline --locked --manifest-path "$p/Cargo.toml"; }
rustc +1.95.0 -Vv
for f in structs blocks; do
    CARGO_TARGET_DIR=$out/test run test --features "${f/structs/}"
done
for b in ${BUILDS:-structs2 blocks2 blocks16}; do
    f=${b%%[0-9]*}; n=${b#"$f"}
    [ ! -e "$out/$b" ] || { echo "$out/$b exists" >&2; exit 1; }
    RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
        CARGO_TARGET_DIR=$out/$b/cgu1 run build --release --features "${f/structs/}" \
        --config "profile.release.package.tokio.codegen-units=$n"
done
