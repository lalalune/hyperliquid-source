#!/bin/bash
# Two builds of harness/ and one control (`other_kind`). Usage: build.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/spot-quote-scales}
mkdir -p "$out"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=7 RUSTFLAGS="-C save-temps -C llvm-args=-import-instr-limit=60"
cd "$p/harness"
for run in a b control; do
    features=()
    [ "$run" = control ] && features=(--features l1/other_kind)
    cargo +1.95.0 build --release --locked --offline --target-dir "$out/quotes-$run" "${features[@]}" >"$out/$run.log" 2>&1
    find "$out/quotes-$run" -name "*.bc" -delete
done
