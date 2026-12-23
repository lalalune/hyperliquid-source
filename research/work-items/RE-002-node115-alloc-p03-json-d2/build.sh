#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY (16 codegen units; nothing runs, the link step is a no-op)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -rf "${out:?}/target" "$out/objects"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps" \
    cargo +1.95.0 rustc -p seqmap_json_visitors --bin seqmap_json_visitors --manifest-path "$here/harness/Cargo.toml" --offline --locked  --release --quiet \
    --target-dir "$out/target" -- -Clinker=true
mkdir "$out/objects"
cp "$out"/target/release/deps/seqmap_json_visitors-*.rcgu.o "$out/objects/"
rm -f "$out"/objects/*no-opt*
