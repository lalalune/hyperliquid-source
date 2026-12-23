#!/bin/bash
# Two builds of harness/ and one control (`last_day_ends`). Usage: build.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/fees-update-triplets}
mkdir -p "$out"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps"
cd "$p/harness"
for run in a b control; do
    features=()
    [ "$run" = control ] && features=(--features l1/last_day_ends)
    cargo +1.95.0 build --release --locked --offline --target-dir "$out/update-$run" "${features[@]}" >"$out/$run.log" 2>&1
    find "$out/update-$run" -name "*.bc" -delete
done
