#!/bin/bash
set -euo pipefail
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true"
out=${1:?fresh output directory}
mkdir -p "$out"
build() {
    local key=$1 harness=$2
    shift 2
    cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu \
        --manifest-path "research/work-items/$harness/Cargo.toml" -j5 \
        --target-dir "$out/$key" "$@" >"$out/$key.log" 2>&1 || { tail -20 "$out/$key.log"; exit 1; }
    echo "$key"
    tail -1 "$out/$key.log"
}
for format in rmp json second; do
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 build "$format" RE-002-node115-serde-family-b/harness --features "$format,content"
done
build pair RE-008-alt-pair-contexts/harness
s=RE-008-alt-state-type-decoders/harness
build state "$s/state" --features full
build evm "$s/evm"
build state-json "$s/state" --features json
build orders RE-008-fam-a-order-decoders/state
build rows RE-008-node115-vendored-p02-decoders/harness
