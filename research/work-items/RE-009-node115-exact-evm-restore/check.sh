#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-exact-evm-restore
: "${ROCKSDB_LIB_DIR:?directory containing librocksdb.a}"
: "${SNAPPY_LIB_DIR:?directory containing libsnappy.a}"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/exact115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
python3 -B - "$CARGO_TARGET_DIR/release/restore-exact" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="exact115-") as d:
    subprocess.run([sys.argv[1], d+"/data"], check=True)
PY
python3 -B "$p/verify_exact.py" "$CARGO_TARGET_DIR"
