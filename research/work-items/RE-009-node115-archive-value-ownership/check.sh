#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-archive-value-ownership
t=${1:-$(mktemp -d "$PWD/work/archive-values.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
sha256sum "$t/release/block-join"
python3 -B - "$t/release/block-join" <<'PY'
import subprocess, sys, tempfile
with tempfile.TemporaryDirectory(prefix="archive-") as d:
    subprocess.run([sys.argv[1], d + "/fixture"], check=True, timeout=180)
PY
python3 -B "$p/verify_values.py" "$t/release/block-join"
