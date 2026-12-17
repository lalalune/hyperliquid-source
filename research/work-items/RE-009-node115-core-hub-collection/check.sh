#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-core-hub-collection
t=${1:-$(mktemp -d "$PWD/work/core-collection.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml" \
    --config profile.release.package.core-hub-collection.codegen-units=8
sha256sum "$t/release/core-hub-collection"
python3 -B - "$t/release/core-hub-collection" <<'PY'
import subprocess, sys, tempfile
with tempfile.TemporaryDirectory(prefix="hub-") as d:
    subprocess.run([sys.argv[1], d + "/fixture"], check=True)
PY
python3 -B "$p/verify_collection.py" "$t/release/core-hub-collection"
