#!/bin/sh
# Build the harness into OUT (a new directory): sh build.sh OUT
# ruint 1.20.0 comes from crates.io (Cargo.lock checksum f5e99bff..., the same archive as
# RE-002-node115-ruint-div-link/ruint-1.20.0.crate); every other crate is a vendored tree of this repository.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$here/harness"
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_TARGET_DIR="$out" \
    cargo +1.95.0 build --release --offline --locked \
    --features pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped
