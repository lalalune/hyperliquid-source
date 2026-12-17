#!/bin/bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cd "$packet/../../.."
export CARGO_BUILD_JOBS=5
base=research/work-items/RE-010-node115-agent-json-serialize-partial/harness
mkdir -p work
tmp=$(mktemp -d work/agent-json.XXXXXXXX)
echo "$tmp"
mkdir "$tmp/slot"
cp -R "$base" "$tmp/slot/harness"
cp "$packet/lib.rs" "$tmp/slot/harness/l1/src/lib.rs"
manifest="$tmp/slot/harness/Cargo.toml"
for build in first second; do
    cargo +1.95.0 rustc --release --locked --offline --manifest-path "$manifest" \
        --target-dir "$tmp/$build" -p hl_l1s_maser_bin -- -Clink-arg=-Wl,--emit-relocs \
        >"$tmp/$build.log" 2>&1 || { tail -30 "$tmp/$build.log"; exit 1; }
done
