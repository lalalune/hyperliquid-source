#!/bin/bash
set -euo pipefail
p=research/work-items/RE-010-node115-i3924-a
export CARGO_TARGET_DIR="$PWD/work/i3924-build"
cargo +1.95.0 build --locked --offline -j2 --manifest-path "$p/Cargo.toml"
python3 -B "$p/replay.py" "$CARGO_TARGET_DIR/debug/compare" | tee "$CARGO_TARGET_DIR/actual.log"
diff -u "$p/offline.log" "$CARGO_TARGET_DIR/actual.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
