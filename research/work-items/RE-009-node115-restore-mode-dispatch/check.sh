#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-restore-mode-dispatch
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/restore115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" --bin copy-evm -- -Ccodegen-units=16
sha256sum "$CARGO_TARGET_DIR/release/copy-evm"
python3 -B - "$CARGO_TARGET_DIR/release/copy-evm" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="restore115-") as d:
    subprocess.run([sys.argv[1], d+"/data"], check=True)
PY
python3 -B "$p/verify_dispatch.py" "$CARGO_TARGET_DIR"
