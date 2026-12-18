#!/usr/bin/env bash
# Run from the repository root with fresh output and offline dependency directories.
set -euo pipefail
here=$(dirname "$0")
out=$1
deps=$2
tokio_deps=$3
mkdir -p "$out"
cp "$here/driver.rs" "$out/driver.rs"
cp "$here/scheduled.rs" "$out/scheduled.rs"
# Keep the production module unchanged except for inner doc comments, which are
# incompatible with include!. The driver supplies the established link context.
sed 's|^//!|//|' src/node115-base/src/production.rs > "$out/production.rs"
if [[ ${MONITOR_SPAWN_STATEMENT:-0} == 1 ]]; then
    sed -i 's/drop(std::thread::spawn(check.clone()));/std::thread::spawn(check.clone());/' \
        "$out/production.rs"
fi
export PRODUCTION_DIR="$(realpath "$out")"
opts=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
      -C save-temps --out-dir "$out" --remap-path-prefix "$PRODUCTION_DIR=production"
      -L "dependency=$tokio_deps" --extern "tokio=$(echo "$tokio_deps"/libtokio-*.rlib)")
rustc +1.95.0 --crate-name sched --crate-type=rlib "${opts[@]}" "$out/driver.rs"
rustc +1.95.0 --crate-name watch "${opts[@]}" -C lto=thin -L "dependency=$deps" \
    --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    --extern "sched=$out/libsched.rlib" "${here%-periodic-monitor}-supervision/main.rs"
