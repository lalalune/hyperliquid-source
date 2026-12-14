#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-evm-restore-preflight
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/pre115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" --bin preflight-evm -- -Ccodegen-units=1
python3 -B - "$CARGO_TARGET_DIR/release/preflight-evm" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="pre115-") as d:
    subprocess.run([sys.argv[1], d+"/data"], check=True)
PY
python3 -B "$p/verify_preflight.py" "$CARGO_TARGET_DIR"
