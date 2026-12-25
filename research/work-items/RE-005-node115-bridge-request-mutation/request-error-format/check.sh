#!/bin/bash
set -euo pipefail
D=$(dirname "$0")
C=src/node115-bridge-request-mutation
sha256sum artifacts/node/115/hl-node "$C"/{lib.rs,Cargo.lock,tests/diagnostics.rs}
rustc +1.95.0 -Vv
readelf --version | head -1
python3 -V
python3 "$D/replay.py" | diff -u "$D/trace.log" -
for mode in debug release; do
    cargo +1.95.0 test --offline --locked --manifest-path "$C/Cargo.toml" --profile "${mode/debug/dev}"
done
cargo +1.95.0 fmt --check --manifest-path "$C/Cargo.toml"
cargo +1.95.0 clippy --offline --locked --manifest-path "$C/Cargo.toml" --all-targets -- -D warnings
