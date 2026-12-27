#!/usr/bin/env bash
set -euo pipefail
# Offline reproducible build for RE-011-i3922-alloy-bits-ser-298d2f0.
# Usage: bash research/work-items/RE-011-i3922-alloy-bits-ser-298d2f0/build.sh [stage_dir] [target_dir]
# Note: stage_dir must sit 4 levels below the repository root (default:
# work/re011-alloy-bits-ser-115/stage/a) so relative vendor paths in
# harness/Cargo.toml resolve identically without rewriting Cargo.toml/Cargo.lock.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
STAGE="${1:-$ROOT/work/re011-alloy-bits-ser-115/stage/a}"
TARGET="${2:-$STAGE/target}"

CRATE_ARCHIVE="$ROOT/research/work-items/RE-002-i11387-const-hex-release-ambiguity/sources/const-hex-1.14.0.crate"
EXPECTED_SHA="4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c"

if [ ! -f "$CRATE_ARCHIVE" ]; then
    echo "ERROR: missing audited archive $CRATE_ARCHIVE" >&2
    exit 1
fi
echo "$EXPECTED_SHA  $CRATE_ARCHIVE" | sha256sum -c - >/dev/null

rm -rf "$STAGE/src" "$STAGE/const-hex-1.14.0" "$STAGE/Cargo.toml" "$STAGE/Cargo.lock"
mkdir -p "$STAGE"
cp "$SCRIPT_DIR/harness/Cargo.toml" "$STAGE/Cargo.toml"
cp "$SCRIPT_DIR/harness/Cargo.lock" "$STAGE/Cargo.lock"
cp -r "$SCRIPT_DIR/harness/src" "$STAGE/src"
tar -xzf "$CRATE_ARCHIVE" -C "$STAGE"

# Clean prior harness .rcgu.o outputs in target dir so only fresh post-ThinLTO objects remain.
if [ -d "$TARGET/release/deps" ]; then
    find "$TARGET/release/deps" -maxdepth 1 \( -name 'evm_rpc_alloy_bits_ser-*' -o -name '*.rcgu.*' \) -type f -delete
fi

CARGO_INCREMENTAL=0 cargo +1.95.0 rustc \
    --release --offline --locked \
    --manifest-path "$STAGE/Cargo.toml" \
    --target-dir "$TARGET" \
    -p evm_rpc_alloy_bits_ser \
    -j4 -- \
    -Csave-temps \
    -Csymbol-mangling-version=v0 \
    -Clinker=true
