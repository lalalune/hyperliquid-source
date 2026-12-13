#!/usr/bin/env bash
set -euo pipefail
a=research/work-items/RE-009-node115-open-family-cleanup
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/family115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
cargo +1.95.0 fmt --check --manifest-path "$a/Cargo.toml"
cargo +1.95.0 build --offline --locked --release --manifest-path "$a/Cargo.toml"
python3 -B - "$CARGO_TARGET_DIR/release/family-open" <<'PY'
import subprocess
import sys
import tempfile
with tempfile.TemporaryDirectory(prefix="family115-") as root:
    subprocess.run([sys.argv[1], root+"/fixture"], check=True)
PY
python3 -B "$a/verify_family.py" "$CARGO_TARGET_DIR"
