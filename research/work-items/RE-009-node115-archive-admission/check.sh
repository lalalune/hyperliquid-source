#!/usr/bin/env bash
set -euo pipefail
a=research/work-items/RE-009-node115-archive-admission
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/adm115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
p=src/node115-db/archive-block
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 fmt --manifest-path "$a/Cargo.toml" --check
for flag in '' --release; do
    cargo +1.95.0 test --offline --locked $flag --manifest-path "$p/Cargo.toml"
done
cargo +1.95.0 build --offline --locked --release --manifest-path "$a/Cargo.toml"
python3 -B - "$CARGO_TARGET_DIR/release/archive-admission" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="adm115-") as d:
    subprocess.run([sys.argv[1], d+"/fixture"], check=True)
PY
python3 -B "$a/verify_admission.py" "$CARGO_TARGET_DIR"
