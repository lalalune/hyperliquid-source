#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-listing
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/listing115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
rustfmt +1.95.0 --edition 2024 --check --config skip_children=true "$p/main.rs" "$p/lib.rs" "$p/sorted.rs"
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
python3 -B - "$CARGO_TARGET_DIR/release/checkpoint-listing" <<'PY'
import subprocess
import sys
import tempfile
with tempfile.TemporaryDirectory(prefix="listing115-") as root:
    subprocess.run([sys.argv[1], root+"/fixture"], check=True)
PY
python3 -B "$p/verify_listing.py" "$CARGO_TARGET_DIR"
shared=$(mktemp -d "$CARGO_TARGET_DIR/sorted.XXXXXXXX")
python3 -B "$p/build_sorted.py" "$CARGO_TARGET_DIR" "$shared"
python3 -B "$p/verify_listing.py" --shared "$shared"
