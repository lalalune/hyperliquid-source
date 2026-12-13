#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-current-evm-snapshot
: "${ROCKSDB_LIB_DIR:?directory containing librocksdb.a}"
: "${SNAPPY_LIB_DIR:?directory containing libsnappy.a}"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/save115.XXXXXXXX")}
export RUSTFLAGS="-C save-temps"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" --check
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" --bin current-evm-snapshot
python3 -B - "$CARGO_TARGET_DIR/release/current-evm-snapshot" <<'PY'
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="save115-") as d:
    subprocess.run([sys.argv[1], d+"/data"], check=True)
PY
python3 -B "$p/verify_save.py" "$CARGO_TARGET_DIR"
