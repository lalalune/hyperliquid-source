#!/bin/bash
# Two independent builds and one control without the second escape user. Usage: build.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:-work/fees-referrer-stage}
mkdir -p "$out"
out=$(cd "$out" && pwd)
z=/home/ubuntu/hl/code_Mainnet/z_vendor
src=$(dirname "$(cargo +1.95.0 metadata --locked --offline --format-version 1 --manifest-path "$p/harness/Cargo.toml" \
    | python3 -c 'import json,sys; print(next(x["manifest_path"] for x in json.load(sys.stdin)["packages"] if x["name"] == "serde_json"))')")
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-Csave-temps -Ccodegen-units=3 --remap-path-prefix=$src=$z/serde_json"
for run in a b control; do
    extra=()
    [ "$run" = control ] && extra=(--features lone_escape)
    cargo +1.95.0 build --release --locked --offline --manifest-path "$p/harness/Cargo.toml" \
        --target-dir "$out/$run" "${extra[@]}" >"$out/$run.log" 2>&1
done
RUSTFLAGS= cargo +1.95.0 test --release --locked --offline --manifest-path "$p/harness/Cargo.toml" \
    --target-dir "$out/test" 2>/dev/null | grep '^test ' | sed 's/; finished in .*//'
