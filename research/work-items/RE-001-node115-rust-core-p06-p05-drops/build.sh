#!/usr/bin/env bash
# Build the vendored-p05 JSON harness of RE-001-node115-foundation-p07-cgu4-slice-drops (unchanged, used in place) twice:
#   OUT/a: default features, 16 codegen units;  OUT/b: feature second, 4 codegen units.
# The compared objects are in OUT/a/release/deps and OUT/b/release/deps.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
m="$here/../RE-001-node115-foundation-p07-cgu4-slice-drops/harness/Cargo.toml"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$m" --target-dir "$1/a"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --release --offline --locked --features second --manifest-path "$m" --target-dir "$1/b"
