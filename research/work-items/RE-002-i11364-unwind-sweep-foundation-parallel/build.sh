#!/usr/bin/env bash
# Rebuild both prior Rust probes offline, using their no-op linker.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
packet="$p/RE-002-i11364-unwind-sweep-foundation-parallel"
mkdir -p work
out=$(mktemp -d work/parallel-unwind.XXXXXXXX)
echo "$out"
export CARGO_HOME="$PWD/$out/cargo" CARGO_INCREMENTAL=0
bash "$p/RE-001-parallel-map-3c6d480/build.sh" "${out#work/}/map"
bash "$p/RE-001-parallel-nested-3c6e0e0/build.sh" "${out#work/}/nested"
python3 -B "$packet/replay.py" --objects "$out"
