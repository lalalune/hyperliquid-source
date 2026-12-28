#!/usr/bin/env bash
# Run from the repository root. Only the synthetic matrix is executed.
set -euo pipefail
here=$(realpath "$(dirname "$0")")
root=$(realpath "${1:?expected a fresh output directory}")
mkdir -p "$root"
mkdir "$root/objects"
export TMPDIR=$root CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
cargo +1.95.0 build -j4 --release --offline --locked --features global-allocator \
    --manifest-path src/node115-base/Cargo.toml --target-dir "$root/base"
cargo +1.95.0 build -j4 --release --offline --locked \
    --manifest-path src/global-constants/Cargo.toml --target-dir "$root/constants"
d=$root/base/release/deps
g=$root/constants/release/deps
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin
    -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)"
    --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)")
rustc +1.95.0 --crate-name probe "${flags[@]}" -Csave-temps -Clinker=true \
    -L "dependency=$g" --extern "global_constants=$(echo "$g"/libglobal_constants-*.rlib)" \
    --extern "chrono=$(echo "$d"/libchrono-*.rlib)" --out-dir "$root/objects" "$here/driver.rs"
rustc +1.95.0 --crate-name matrix "${flags[@]}" -o "$root/matrix" "$here/trace.rs"
"$root/matrix" > "$root/trace.jsonl"
