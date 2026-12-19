#!/bin/bash
set -euo pipefail
out=${1:?fresh output directory}
mkdir -p "$out"
export CARGO_INCREMENTAL=0
build() {
    local key=$1 path=$2 flags=$3
    echo "building $key"
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Csave-temps -Clinker=true $flags" \
        cargo +1.95.0 build -j5 --offline --locked --release --target x86_64-unknown-linux-gnu \
        --target-dir "$out/$key" --manifest-path "research/work-items/$path/harness/Cargo.toml" \
        > "$out/$key.log" 2>&1 || { tail -20 "$out/$key.log"; exit 1; }
    tail -1 "$out/$key.log"
}
v0=-Csymbol-mangling-version=v0
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 build seqmap RE-001-node115-foundation-seqmap-json-visitors ""
build dex RE-007-node115-dex-registry-identity-batch-9 "$v0 -Cllvm-args=-import-instr-limit=70"
