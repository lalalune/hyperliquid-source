#!/usr/bin/env bash
set -euo pipefail
out=${1:?provide a fresh output directory}
p=$(dirname "$0")
export CARGO_TARGET_DIR="$out/base"
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin
cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml -j2 --release --locked --offline
d=$CARGO_TARGET_DIR/release/deps
args=(--crate-name driver --edition=2024 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps)
externs=()
for name in node115_daycount_date node115_latency_ema_projection node115_time_producer chrono anyhow; do
    files=("$d"/lib"$name"-*.rlib)
    if [[ ${#files[@]} != 1 || ! -f ${files[0]} ]]; then
        echo "Expected one $name rlib in $d" >&2
        exit 1
    fi
    externs+=(--extern "$name=${files[0]}")
done
mkdir -p "$out/hour" "$out/formatter"
rustc +1.95.0 "$p/main.rs" "${args[@]}" -C codegen-units=1 -C passes=sink \
    -L "dependency=$d" "${externs[@]}" --out-dir "$out/hour"
rustc +1.95.0 "$p/formatter.rs" "${args[@]}" -C codegen-units=16 --out-dir "$out/formatter"
