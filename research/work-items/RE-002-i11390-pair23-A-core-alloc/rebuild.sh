#!/usr/bin/env bash
# Rust 1.95.0 Linux object generation only. Never execute the captured node or probes.
set -euo pipefail
p=$(dirname "$0")
out=${1:?new output directory}
mkdir "$out"
export CARGO_BUILD_JOBS=1
for pass in a b; do
    bash "$p/queue.sh" "$out/queue-$pass"
    bash "$p/bulk.sh" "$out/paired-$pass" 120 research/work-items/RE-001-foundation-map-loaders/main.rs
done
for config in 4,120 3,100 3,120; do
    bash "$p/bulk.sh" "$out/bulk-$config" "${config#*,}" "$p/bulk.rs" "${config%,*}"
done
bash "$p/http.sh" "$out/http-a"
for check in compare_bodies edges nested; do
    python3 -B "$p/$check.py" --build "$out"
done
