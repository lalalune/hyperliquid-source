#!/usr/bin/env bash
# Run from the repository root, with a relative private scratch directory.
set -euo pipefail
out=${1:?private build path}
[[ "$out" != /* ]]
d=research/work-items/RE-001-node115-foundation-daily-liner
registration=research/work-items/RE-001-node115-foundation-registration-retry
writer=research/work-items/RE-001-node115-foundation-record-writer
mkdir -p "$out"
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
rustc +1.95.0 -vV
set -x
for key in reg node115-base global-constants; do
    path="src/$key"
    if [[ "$key" = reg ]]; then path="$registration"; fi
    CARGO_TARGET_DIR="$PWD/$out/$key" cargo +1.95.0 build --locked --offline --release --jobs=1 --manifest-path "$path/Cargo.toml"
done
for mode in open hourly; do
    bash "$d/$mode/build.sh" "$out" "$out/$mode"
done
a="$out/node115-base/release/deps"
g="$out/reg/release/deps"
mkdir -p "$out/writer"
rustc +1.95.0 --crate-name opener --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
    -Crelocation-model=pie -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true \
    --out-dir "$out/writer" -L "dependency=$a" -L "dependency=$g" \
    --extern "chrono=$(echo "$a"/libchrono-*.rlib)" \
    --extern "anyhow=$(echo "$a"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$g"/libtikv_jemallocator-*.rlib)" "$writer/main.rs"
