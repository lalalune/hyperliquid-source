#!/bin/bash
# Build the probe for 0x22cf700 into $1 (a new directory). Static: node #115 is never run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2
export RUSTFLAGS='-Clink-arg=-Wl,--emit-relocs'
cargo +1.95.0 build --release --offline --locked --manifest-path "$here/harness/Cargo.toml" \
    --target-dir "$out" --config profile.release.package.eip2930_pretty.codegen-units=3
