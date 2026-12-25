#!/bin/bash
# Two builds of harness/ and one control (`other_kind`). Usage: build.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/spot-freeze-and-links}
mkdir -p "$out"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps"
cd "$p/harness"
for run in a b control; do
    features=()
    [ "$run" = control ] && features=(--features l1/other_kind)
    cargo +1.95.0 build --release --locked --offline --target-dir "$out/freeze-$run" "${features[@]}" >"$out/$run.log" 2>&1
    find "$out/freeze-$run" -name "*.bc" -delete
done
