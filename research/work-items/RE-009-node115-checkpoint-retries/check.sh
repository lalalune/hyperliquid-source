#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-retries
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/retries115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
rustfmt +1.95.0 --edition 2024 --check --config skip_children=true "$p/main.rs" "$p/time.rs"
for mode in minimal exercise; do
    args=()
    if [[ $mode == exercise ]]; then args+=(--features exercise); fi
    cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml" "${args[@]}"
    if [[ $mode == exercise ]]; then
        python3 -B - "$CARGO_TARGET_DIR/release/checkpoint-retries" <<'PY'
import subprocess
import sys
import tempfile
with tempfile.TemporaryDirectory(prefix="retry115-") as root:
    subprocess.run([sys.argv[1], root+"/fixture"], check=True)
PY
    fi
    python3 -B "$p/verify_retries.py" "$CARGO_TARGET_DIR" "$mode"
done
